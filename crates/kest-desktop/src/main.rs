//! Real static-musl KVM/Linux desktop entrypoint for Kest OS.

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use kest_compositor::{KeyMods, PointerButton};
use kest_desktop::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, DESKTOP_READY_PREFIX, DesktopMounts, DesktopSession,
    EvdevInput, EvdevReader, INIT_READY_BANNER, KEY_POWER, MAX_LINE_BYTES, ReadFrame,
    backend_kind_str, clean_shutdown, handle_serial_command, handle_serial_command_interactive,
    read_bounded_line, setup_mounts, theme_label,
};
use kest_gfx::Renderer;
use kest_pal::{Clock, LinuxPal, Power, PowerAction};

const FALLBACK_WIDTH: u32 = 640;
const FALLBACK_HEIGHT: u32 = 480;

const KEY_LEFTCTRL: u16 = 29;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_RIGHTSHIFT: u16 = 54;
const KEY_LEFTALT: u16 = 56;
const KEY_RIGHTCTRL: u16 = 97;
const KEY_RIGHTALT: u16 = 100;
const KEY_LEFTMETA: u16 = 125;
const KEY_RIGHTMETA: u16 = 126;

#[derive(Default)]
struct ModTracker {
    lshift: bool,
    rshift: bool,
    lctrl: bool,
    rctrl: bool,
    lalt: bool,
    ralt: bool,
    lmeta: bool,
    rmeta: bool,
}

impl ModTracker {
    fn update(&mut self, code: u16, pressed: bool) -> bool {
        match code {
            KEY_LEFTSHIFT => self.lshift = pressed,
            KEY_RIGHTSHIFT => self.rshift = pressed,
            KEY_LEFTCTRL => self.lctrl = pressed,
            KEY_RIGHTCTRL => self.rctrl = pressed,
            KEY_LEFTALT => self.lalt = pressed,
            KEY_RIGHTALT => self.ralt = pressed,
            KEY_LEFTMETA => self.lmeta = pressed,
            KEY_RIGHTMETA => self.rmeta = pressed,
            _ => return false,
        }
        true
    }

    const fn mods(&self) -> KeyMods {
        KeyMods {
            shift: self.lshift || self.rshift,
            ctrl: self.lctrl || self.rctrl,
            alt: self.lalt || self.ralt,
            super_key: self.lmeta || self.rmeta,
        }
    }
}

fn is_interactive_mode() -> bool {
    env::var("KEST_DESKTOP_INTERACTIVE").as_deref() == Ok("1")
        || env::args().any(|a| a == "--interactive")
}

fn emit_line(line: &str) {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    let _ = writeln!(lock, "{line}");
    let _ = lock.flush();
}

fn run_serial_loop(
    pal: &mut LinuxPal,
    session: &mut DesktopSession,
    renderer: &mut Renderer,
    mounts: &mut DesktopMounts,
) {
    let mut input = EvdevReader::default();
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut raw = Vec::new();
    loop {
        match read_bounded_line(&mut reader, &mut raw, MAX_LINE_BYTES) {
            Ok(ReadFrame::Eof) => break,
            Ok(ReadFrame::TooLong) => emit_line("ERR line too long"),
            Ok(ReadFrame::Line) => match std::str::from_utf8(&raw) {
                Ok(line) => {
                    if let Some(outcome) =
                        handle_serial_command(line, session, renderer, &mut input, pal)
                    {
                        for out in outcome.lines {
                            emit_line(&out);
                        }
                        if outcome.poweroff {
                            if let Err(err) = clean_shutdown(pal, session, mounts) {
                                emit_line(&format!("KEST_INIT_ERROR poweroff: {err}"));
                            }
                            return;
                        }
                    }
                }
                Err(_) => emit_line("ERR invalid utf-8"),
            },
            Err(_) => break,
        }
    }
}

fn spawn_serial_reader() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut raw = Vec::new();
        loop {
            match read_bounded_line(&mut reader, &mut raw, MAX_LINE_BYTES) {
                Ok(ReadFrame::Line) => {
                    if let Ok(s) = String::from_utf8(raw.clone())
                        && tx.send(s).is_err()
                    {
                        break;
                    }
                }
                Ok(ReadFrame::TooLong) => emit_line("ERR line too long"),
                Ok(ReadFrame::Eof) | Err(_) => break,
            }
        }
    });
    rx
}

fn run_interactive_loop(
    pal: &mut LinuxPal,
    session: &mut DesktopSession,
    renderer: &mut Renderer,
    mounts: &mut DesktopMounts,
) {
    session.set_deterministic_mode(false);
    let mut input = EvdevReader::default();
    if let Err(err) = input.arm() {
        emit_line(&format!("ERR input: {err}"));
    }
    let serial_rx = spawn_serial_reader();
    let mut mods = ModTracker::default();
    let mut last_tick_ns = pal.now_monotonic_ns();
    const IDLE_TICK_INTERVAL_NS: u64 = 50_000_000;

    loop {
        let mut dirty = false;

        while let Some(ev) = input.try_recv_input() {
            match ev {
                EvdevInput::RelMotion { dx, dy } => {
                    if let Err(err) = session.handle_pointer_motion(dx, dy, pal) {
                        emit_line(&format!("ERR pointer: {err}"));
                    }
                    dirty = true;
                }
                EvdevInput::Button { code, pressed } => {
                    let btn = match code {
                        BTN_LEFT => PointerButton::Left,
                        BTN_RIGHT => PointerButton::Right,
                        BTN_MIDDLE => PointerButton::Middle,
                        _ => continue,
                    };
                    match session.handle_pointer_button(btn, pressed, pal) {
                        Ok(Some(marker)) => emit_line(&marker),
                        Ok(None) => {}
                        Err(err) => emit_line(&format!("ERR button: {err}")),
                    }
                    dirty = true;
                }
                EvdevInput::Key { code, value } => {
                    let pressed = value != 0;
                    let is_repeat = value == 2;
                    if mods.update(code, pressed) {
                        continue;
                    }
                    if !pressed {
                        continue;
                    }
                    if code == KEY_POWER && !is_repeat {
                        emit_line("POWEROFF_BEGIN");
                        if let Err(err) = clean_shutdown(pal, session, mounts) {
                            emit_line(&format!("KEST_INIT_ERROR poweroff: {err}"));
                        }
                        return;
                    }
                    match session.handle_evdev_key_event(code, mods.mods(), is_repeat, pal) {
                        Ok(Some(marker)) if marker == "KEST_SUSPEND_REQUESTED" => {
                            emit_line(&marker);
                            if let Err(err) = pal.request_power(PowerAction::Suspend) {
                                emit_line(&format!("ERR suspend: {err}"));
                            }
                        }
                        Ok(Some(marker)) => emit_line(&marker),
                        Ok(None) => {}
                        Err(err) => emit_line(&format!("ERR key: {err}")),
                    }
                    dirty = true;
                }
            }
        }

        while let Ok(line) = serial_rx.try_recv() {
            if let Some(outcome) =
                handle_serial_command_interactive(&line, session, renderer, &mut input, pal)
            {
                for out in outcome.lines {
                    emit_line(&out);
                }
                if outcome.poweroff {
                    if let Err(err) = clean_shutdown(pal, session, mounts) {
                        emit_line(&format!("KEST_INIT_ERROR poweroff: {err}"));
                    }
                    return;
                }
            }
        }

        let now_ns = pal.now_monotonic_ns();
        if now_ns.saturating_sub(last_tick_ns) >= IDLE_TICK_INTERVAL_NS {
            last_tick_ns = now_ns;
            let tel_changed = session.update_system_telemetry(pal);
            let idle_changed = session.tick_idle(pal);
            if tel_changed || idle_changed {
                dirty = true;
            }
        }

        if dirty {
            if let Err(err) = session.render_to_renderer(renderer, pal) {
                emit_line(&format!("ERR render: {err}"));
            }
        } else {
            thread::sleep(Duration::from_millis(8));
        }
    }
}

fn main() {
    let mut pal = LinuxPal::default();
    let explicit_dev = env::var("KEST_DATA_DEV").ok();
    let mut mounts = match setup_mounts(&mut pal, explicit_dev.as_deref()) {
        Ok(m) => m,
        Err(err) => {
            emit_line(&format!("KEST_INIT_ERROR mount: {err}"));
            return;
        }
    };

    let mut renderer = match Renderer::open_best_available(FALLBACK_WIDTH, FALLBACK_HEIGHT) {
        Ok(r) => r,
        Err(err) => {
            emit_line(&format!("KEST_INIT_ERROR renderer: {err}"));
            return;
        }
    };
    let width = renderer.framebuffer().width();
    let height = renderer.framebuffer().height();
    let backend = backend_kind_str(renderer.backend_kind());

    let mut session = match DesktopSession::boot(&mut pal, &mounts.state_path, width, height) {
        Ok(s) => s,
        Err(err) => {
            emit_line(&format!("KEST_INIT_ERROR desktop boot: {err}"));
            return;
        }
    };

    let interactive = is_interactive_mode();
    if interactive {
        session.set_deterministic_mode(false);
    }
    let sched_ext = session.sync_scheduler_policy(&mut pal);
    let _ = session.update_system_telemetry(&pal);

    if let Err(err) = session.render_to_renderer(&mut renderer, &pal) {
        emit_line(&format!("KEST_INIT_ERROR frame0: {err}"));
        return;
    }

    emit_line(&format!(
        "{DESKTOP_READY_PREFIX} session_id={} backend={backend} width={width} height={height} theme={} restarts={} sched_ext={sched_ext}",
        session.session_id(),
        theme_label(session.theme_mode()),
        session.restarts(),
    ));
    emit_line(INIT_READY_BANNER);

    if interactive {
        run_interactive_loop(&mut pal, &mut session, &mut renderer, &mut mounts);
    } else {
        run_serial_loop(&mut pal, &mut session, &mut renderer, &mut mounts);
    }
}

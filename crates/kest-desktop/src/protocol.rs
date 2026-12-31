//! Serial command protocol, PAL-pure mount/shutdown helpers, evdev input polling, and DSP tones.

use std::f64::consts::TAU;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use kest_compositor::KeyMods;
use kest_gfx::{BackendKind, Renderer};
use kest_net::{
    DEFAULT_RESOLV_CONF_PATH, DhcpAction, DhcpClient, DhcpConfig, DnsConfig, LinuxNetBackend,
    NetBackend, RouteEntry,
};
use kest_pal::{Clock, Ipc, MountFlags, Net, Power, PowerAction, Storage};
use kest_state::{OwnedStateValue, StateStore};
use kest_term::{LinuxPty, PtyBackend};
use kest_wayland::WaylandSocketServer;

use crate::session::{DesktopSession, INSPECTOR_BANNER, theme_label};

/// Readiness marker emitted before [`INIT_READY_BANNER`] reporting active desktop state.
pub const DESKTOP_READY_PREFIX: &str = "KEST_DESKTOP_READY";

/// Readiness marker synchronized with `./kest look` and Tier 2 QEMU harnesses.
pub const INIT_READY_BANNER: &str = "KEST_INIT_READY";

/// Maximum accepted serial command line length in bytes.
pub const MAX_LINE_BYTES: usize = 1024;

/// Linux `struct input_event` size on `x86_64` (`timeval` 16B + `type` 2B + `code` 2B + `value` 4B).
pub const INPUT_EVENT_BYTES: usize = 24;

/// Linux evdev key event type (`EV_KEY`).
pub const EV_KEY: u16 = 1;
/// Linux evdev relative pointer motion event type (`EV_REL`).
pub const EV_REL: u16 = 2;
/// Relative pointer axis codes (`REL_X`, `REL_Y`).
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
/// Mouse button codes (`BTN_LEFT`, `BTN_RIGHT`, `BTN_MIDDLE`).
pub const BTN_LEFT: u16 = 272;
pub const BTN_RIGHT: u16 = 273;
pub const BTN_MIDDLE: u16 = 274;

/// Linux evdev `KEY_POWER` code for ACPI/virtio power button shutdown.
pub const KEY_POWER: u16 = 116;

/// Default `/dev/dsp` sample rate (8 kHz, unsigned 8-bit mono PCM).
pub const DSP_SAMPLE_RATE: u32 = 8_000;
const MIN_TONE_HZ: u32 = 20;
const MAX_TONE_HZ: u32 = 3_800;
const MIN_TONE_MS: u32 = 50;
const MAX_TONE_MS: u32 = 5_000;

/// Resolved filesystem mount state from [`setup_mounts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopMounts {
    pub state_path: String,
    pub data_root: String,
    pub mounted_data_blk: bool,
}

/// Canonical string label for [`BackendKind`].
pub const fn backend_kind_str(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::GbmGles => "gbm-gles",
        BackendKind::Vulkan => "vulkan",
        BackendKind::DrmDumb => "drm-dumb",
        BackendKind::Fbdev => "fbdev",
        BackendKind::Headless => "headless",
    }
}

/// Prepare minimal virtual/tmpfs/data mounts strictly through `kest_pal::Storage`.
///
/// When `explicit_data_dev` is `Some(dev)` (non-empty), mounting `dev` as persistent `ext4` on
/// `/data` is mandatory and fails closed instead of silently degrading to volatile `/tmp`.
pub fn setup_mounts<P: Storage>(
    pal: &mut P,
    explicit_data_dev: Option<&str>,
) -> kest_proto::Result<DesktopMounts> {
    let _ = pal.mount_kernel_fs();
    for dir in ["/tmp", "/run", "/data", "/dev/pts"] {
        let _ = pal.create_dir(dir);
    }
    let _ = pal.mount("devpts", "/dev/pts", "devpts", MountFlags::NONE, "");
    let tmp_flags = MountFlags::NO_SUID | MountFlags::NO_DEV;
    for tgt in ["/tmp", "/run"] {
        let _ = pal.mount("tmpfs", tgt, "tmpfs", tmp_flags, "");
    }

    if let Some(dev) = explicit_data_dev.map(str::trim).filter(|s| !s.is_empty()) {
        if !pal.exists(dev)? {
            return Err(kest_proto::Error::NotFound);
        }
        pal.mount(dev, "/data", "ext4", tmp_flags, "")?;
        let _ = pal.create_dir("/data/state");
        return Ok(DesktopMounts {
            state_path: String::from("/data/state/kest"),
            data_root: String::from("/data"),
            mounted_data_blk: true,
        });
    }

    for dev in ["/dev/vda", "/dev/vdb"] {
        if matches!(pal.exists(dev), Ok(true))
            && pal.mount(dev, "/data", "ext4", tmp_flags, "").is_ok()
        {
            let _ = pal.create_dir("/data/state");
            return Ok(DesktopMounts {
                state_path: String::from("/data/state/kest"),
                data_root: String::from("/data"),
                mounted_data_blk: true,
            });
        }
    }

    let _ = pal.create_dir("/tmp/kest-state");
    Ok(DesktopMounts {
        state_path: String::from("/tmp/kest-state/kest"),
        data_root: String::from("/tmp/kest-state"),
        mounted_data_blk: false,
    })
}

/// Reconcile state durability, sync filesystem, unmount `/data` if mounted, and invoke
/// `pal.request_power(PowerAction::PowerOff)`.
pub fn clean_shutdown<P: Storage + Clock + Power>(
    pal: &mut P,
    session: &mut DesktopSession,
    mounts: &mut DesktopMounts,
) -> kest_proto::Result<()> {
    if !session.store().durability_confirmed() {
        session.store_mut().reconcile_durable(pal)?;
    }
    pal.sync_fs(&mounts.data_root)?;
    if mounts.mounted_data_blk {
        pal.umount(&mounts.data_root)?;
        mounts.mounted_data_blk = false;
    }
    pal.request_power(PowerAction::PowerOff)
}

/// Parsed Linux evdev key event (`code` + `value`: 0=release, 1=press, 2=repeat).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvdevEvent {
    pub code: u16,
    pub value: i32,
}

/// Unified evdev input event covering keyboard keys, relative pointer motion, and mouse buttons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvdevInput {
    Key { code: u16, value: i32 },
    RelMotion { dx: i32, dy: i32 },
    Button { code: u16, pressed: bool },
}

/// Parse a raw 24-byte x86_64 Linux `struct input_event` into `(ev_type, code, value)`.
pub fn parse_input_event(raw: &[u8; INPUT_EVENT_BYTES]) -> (u16, u16, i32) {
    let ev_type = u16::from_le_bytes([raw[16], raw[17]]);
    let code = u16::from_le_bytes([raw[18], raw[19]]);
    let value = i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    (ev_type, code, value)
}

/// Non-unsafe `/dev/input/event0..8` background keyboard & pointer reader.
#[derive(Default)]
pub struct EvdevReader {
    rx: Option<mpsc::Receiver<EvdevInput>>,
    device_count: usize,
}

impl EvdevReader {
    /// Open all available `/dev/input/event0..8` devices and spawn reader threads (idempotent).
    pub fn arm(&mut self) -> io::Result<usize> {
        if self.rx.is_some() {
            return Ok(self.device_count);
        }
        let files: Vec<File> = (0..8)
            .filter_map(|i| File::open(format!("/dev/input/event{i}")).ok())
            .collect();
        if files.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no /dev/input/event* devices available",
            ));
        }
        let count = files.len();
        let (tx, rx) = mpsc::channel::<EvdevInput>();
        for mut file in files {
            let tx_c = tx.clone();
            thread::spawn(move || {
                let mut raw = [0u8; INPUT_EVENT_BYTES];
                while file.read_exact(&mut raw).is_ok() {
                    let (ev_type, code, value) = parse_input_event(&raw);
                    let parsed = match ev_type {
                        EV_KEY if matches!(code, BTN_LEFT | BTN_RIGHT | BTN_MIDDLE) => {
                            Some(EvdevInput::Button {
                                code,
                                pressed: value != 0,
                            })
                        }
                        EV_KEY => Some(EvdevInput::Key { code, value }),
                        EV_REL if code == REL_X => Some(EvdevInput::RelMotion { dx: value, dy: 0 }),
                        EV_REL if code == REL_Y => Some(EvdevInput::RelMotion { dx: 0, dy: value }),
                        _ => None,
                    };
                    if let Some(ev) = parsed
                        && tx_c.send(ev).is_err()
                    {
                        break;
                    }
                }
            });
        }
        self.rx = Some(rx);
        self.device_count = count;
        Ok(count)
    }

    /// Block until the next `EV_KEY` key press (`value == 1`) arrives.
    pub fn wait_key_press(&mut self) -> io::Result<u16> {
        let _ = self.arm()?;
        let rx = self
            .rx
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "input not armed"))?;
        loop {
            let ev = rx
                .recv()
                .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "evdev closed"))?;
            if let EvdevInput::Key { code, value: 1 } = ev {
                return Ok(code);
            }
        }
    }

    /// Drain any pending evdev keyboard event without blocking.
    pub fn try_recv(&self) -> Option<EvdevEvent> {
        let rx = self.rx.as_ref()?;
        loop {
            match rx.try_recv().ok()? {
                EvdevInput::Key { code, value } => return Some(EvdevEvent { code, value }),
                EvdevInput::RelMotion { .. } | EvdevInput::Button { .. } => continue,
            }
        }
    }

    /// Drain any pending unified keyboard or pointer evdev input without blocking.
    pub fn try_recv_input(&self) -> Option<EvdevInput> {
        self.rx.as_ref()?.try_recv().ok()
    }
}

/// Outcome returned by [`handle_serial_command`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutcome {
    pub lines: Vec<String>,
    pub poweroff: bool,
}

impl CommandOutcome {
    fn single(line: impl Into<String>) -> Self {
        Self {
            lines: vec![line.into()],
            poweroff: false,
        }
    }
}

/// Process a single serial protocol line against `session` and `renderer` (allowing blocking
/// `WAIT_KEY` for deterministic scene/test mode).
pub fn handle_serial_command<P: Storage + Clock + Net + Ipc + Power>(
    raw_line: &str,
    session: &mut DesktopSession,
    renderer: &mut Renderer,
    input: &mut EvdevReader,
    pal: &mut P,
) -> Option<CommandOutcome> {
    handle_serial_command_inner(raw_line, session, renderer, input, pal, true)
}

/// Process a single serial protocol line in interactive desktop mode (rejects blocking `WAIT_KEY`
/// so serial commands cannot freeze the interactive event loop).
pub fn handle_serial_command_interactive<P: Storage + Clock + Net + Ipc + Power>(
    raw_line: &str,
    session: &mut DesktopSession,
    renderer: &mut Renderer,
    input: &mut EvdevReader,
    pal: &mut P,
) -> Option<CommandOutcome> {
    handle_serial_command_inner(raw_line, session, renderer, input, pal, false)
}

fn handle_serial_command_inner<P: Storage + Clock + Net + Ipc + Power>(
    raw_line: &str,
    session: &mut DesktopSession,
    renderer: &mut Renderer,
    input: &mut EvdevReader,
    pal: &mut P,
    allow_blocking_wait: bool,
) -> Option<CommandOutcome> {
    let trimmed = raw_line.trim_end_matches(['\r', '\n']).trim();
    if trimmed.is_empty() {
        return None;
    }

    match trimmed {
        "PING" => return Some(CommandOutcome::single("PONG")),
        "ARM_INPUT" => {
            return Some(match input.arm() {
                Ok(_) => CommandOutcome::single("INPUT_OK armed"),
                Err(e) => CommandOutcome::single(format!("ERR input: {e}")),
            });
        }
        "WAIT_KEY" => {
            if !allow_blocking_wait {
                return Some(CommandOutcome::single(
                    "ERR WAIT_KEY unsupported in interactive mode",
                ));
            }
            return Some(match input.wait_key_press() {
                Ok(code) => {
                    let mut lines = Vec::with_capacity(2);
                    match session.handle_evdev_key(code, KeyMods::NONE, pal) {
                        Ok(Some(marker)) => lines.push(marker),
                        Ok(None) => {}
                        Err(e) => return Some(CommandOutcome::single(format!("ERR key: {e}"))),
                    }
                    if let Err(e) = session.render_to_renderer(renderer, pal) {
                        return Some(CommandOutcome::single(format!("ERR render: {e}")));
                    }
                    lines.push(format!("KEY_OK {code}"));
                    CommandOutcome {
                        lines,
                        poweroff: false,
                    }
                }
                Err(e) => CommandOutcome::single(format!("ERR key: {e}")),
            });
        }
        "DESKTOP_STATUS" => {
            let line = format!(
                "DESKTOP_STATUS session_id={} theme={} windows={} frames={} restarts={} backend={}",
                session.session_id(),
                theme_label(session.theme_mode()),
                session.window_count(),
                session.frame_count(),
                session.restarts(),
                backend_kind_str(renderer.backend_kind()),
            );
            return Some(CommandOutcome::single(line));
        }
        "TERM_TEXT" => {
            return Some(CommandOutcome::single(format!(
                "TERM_TEXT {}",
                session.focused_terminal_text_line()
            )));
        }
        "TOGGLE_THEME" => {
            return Some(match session.toggle_theme_live(pal) {
                Ok(mode) => match session.render_to_renderer(renderer, pal) {
                    Ok(_) => CommandOutcome::single(format!(
                        "KEST_THEME_SWITCHED mode={} restarts={} session_id={}",
                        theme_label(mode),
                        session.restarts(),
                        session.session_id(),
                    )),
                    Err(e) => CommandOutcome::single(format!("ERR render: {e}")),
                },
                Err(e) => CommandOutcome::single(format!("ERR theme: {e}")),
            });
        }
        "POWEROFF" => {
            return Some(CommandOutcome {
                lines: vec![String::from("POWEROFF_BEGIN")],
                poweroff: true,
            });
        }
        _ => {}
    }

    if let Some(title_arg) = trimmed.strip_prefix("OPEN_WINDOW ") {
        let title = title_arg.trim();
        if title.is_empty() {
            return Some(CommandOutcome::single("ERR open_window: empty title"));
        }
        return Some(
            match session.open_terminal_window(title, "kest.terminal", INSPECTOR_BANNER, pal) {
                Ok(wid) => match session.render_to_renderer(renderer, pal) {
                    Ok(_) => CommandOutcome::single(format!(
                        "WINDOW_OK id={} windows={}",
                        wid.0,
                        session.window_count()
                    )),
                    Err(e) => CommandOutcome::single(format!("ERR render: {e}")),
                },
                Err(e) => CommandOutcome::single(format!("ERR open_window: {e}")),
            },
        );
    }

    if let Some(mode_arg) = trimmed.strip_prefix("SCENE_RENDER ") {
        let mode = mode_arg.trim();
        return Some(match session.setup_scene(mode, pal) {
            Ok(()) => match session.render_to_renderer(renderer, pal) {
                Ok(_) => CommandOutcome::single(format!("SCENE_OK {mode}")),
                Err(e) => CommandOutcome::single(format!("ERR scene: {e}")),
            },
            Err(e) => CommandOutcome::single(format!("ERR scene: {e}")),
        });
    }

    if let Some(rest) = trimmed.strip_prefix("PLAY_TONE ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return Some(CommandOutcome::single(
                "ERR tone: usage PLAY_TONE <hz> <ms>",
            ));
        }
        let Some(hz) = parts[0]
            .parse::<u32>()
            .ok()
            .filter(|v| (MIN_TONE_HZ..=MAX_TONE_HZ).contains(v))
        else {
            return Some(CommandOutcome::single(format!(
                "ERR tone: hz must be in {MIN_TONE_HZ}..={MAX_TONE_HZ}"
            )));
        };
        let Some(ms) = parts[1]
            .parse::<u32>()
            .ok()
            .filter(|v| (MIN_TONE_MS..=MAX_TONE_MS).contains(v))
        else {
            return Some(CommandOutcome::single(format!(
                "ERR tone: ms must be in {MIN_TONE_MS}..={MAX_TONE_MS}"
            )));
        };
        let pcm = synthesize_sine_u8(hz, ms, DSP_SAMPLE_RATE);
        return Some(match write_dsp_tone(&pcm) {
            Ok(()) => CommandOutcome::single(format!("TONE_OK {hz} {ms}")),
            Err(e) => CommandOutcome::single(format!("ERR tone: {e}")),
        });
    }

    if trimmed == "NET_DHCP_SYNC" {
        return Some(match run_live_dhcp_sync(session, pal) {
            Ok(msg) => CommandOutcome::single(msg),
            Err(e) => CommandOutcome::single(format!("ERR net_dhcp: {e}")),
        });
    }

    if let Some(rest) = trimmed.strip_prefix("PTY_EXEC ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.is_empty() {
            return Some(CommandOutcome::single(
                "ERR pty: usage PTY_EXEC <prog> [args...]",
            ));
        }
        return Some(match run_live_pty_exec(parts[0], &parts[1..], session) {
            Ok(msg) => CommandOutcome::single(msg),
            Err(e) => CommandOutcome::single(format!("ERR pty: {e}")),
        });
    }

    if let Some(rest) = trimmed.strip_prefix("WAYLAND_CLIENT_TEST ") {
        let client_bin = rest.trim();
        if client_bin.is_empty() {
            return Some(CommandOutcome::single(
                "ERR wayland: usage WAYLAND_CLIENT_TEST <client_bin>",
            ));
        }
        return Some(
            match run_live_wayland_client_test(client_bin, session, renderer, pal) {
                Ok(msg) => CommandOutcome::single(msg),
                Err(e) => CommandOutcome::single(format!("ERR wayland: {e}")),
            },
        );
    }

    if let Some(rest) = trimmed.strip_prefix("BENCH_FRAMES ") {
        let count = rest.trim().parse::<usize>().unwrap_or(0).clamp(1, 240);
        return Some(match run_bench_frames(count, session, renderer, pal) {
            Ok(msg) => CommandOutcome::single(msg),
            Err(e) => CommandOutcome::single(format!("ERR bench: {e}")),
        });
    }

    if let Some(rest) = trimmed.strip_prefix("BENCH_CORE ") {
        let iters = rest.trim().parse::<usize>().unwrap_or(200).clamp(10, 1000);
        return Some(match run_bench_core(iters, pal) {
            Ok(msg) => CommandOutcome::single(msg),
            Err(e) => CommandOutcome::single(format!("ERR bench: {e}")),
        });
    }

    if trimmed == "SCX_STATUS" {
        let raw = pal
            .sched_ext_state()
            .unwrap_or_else(|_| String::from("unavailable"));
        let clean = raw.split_whitespace().collect::<Vec<_>>().join("_");
        let st = if clean.is_empty() {
            String::from("unavailable")
        } else {
            clean
        };
        return Some(CommandOutcome::single(format!("SCX_OK state={st}")));
    }

    if trimmed == "SCX_ATTACH" {
        return Some(match pal.attach_sched_ext() {
            Ok(st) => CommandOutcome::single(format!("SCX_OK state={st}")),
            Err(e) => CommandOutcome::single(format!("ERR scx: {e}")),
        });
    }

    if trimmed == "SCX_DETACH" {
        return Some(match pal.detach_sched_ext() {
            Ok(()) => {
                let st = pal
                    .sched_ext_state()
                    .unwrap_or_else(|_| String::from("unavailable"));
                CommandOutcome::single(format!("SCX_OK state={st}"))
            }
            Err(e) => CommandOutcome::single(format!("ERR scx: {e}")),
        });
    }

    if trimmed == "BENCH_SCX" {
        return Some(match run_bench_scx(pal) {
            Ok(msg) => CommandOutcome::single(msg),
            Err(e) => CommandOutcome::single(format!("ERR bench: {e}")),
        });
    }

    Some(CommandOutcome::single(format!(
        "ERR unknown command: {trimmed}"
    )))
}

fn run_live_dhcp_sync<P: Storage + Clock + Net>(
    session: &mut DesktopSession,
    pal: &mut P,
) -> kest_proto::Result<String> {
    let mut backend = LinuxNetBackend::new(pal);
    let links = backend.list_links_live()?;
    let target = links
        .into_iter()
        .find(|l| l.name != "lo")
        .ok_or(kest_proto::Error::NotFound)?;
    backend.set_link_up(&target.name, true)?;
    let mut client = DhcpClient::new(target.mac, 0x4b45_5301, DhcpConfig::default());
    let mut now_ns = 1_000_000_000u64;
    if let DhcpAction::Send(pkt) = client.start(now_ns) {
        backend.send_dhcp(&target.name, &pkt)?;
    }

    let mut acquired = None;
    for _ in 0..160 {
        while let Some(pkt) = backend.recv_dhcp(&target.name)? {
            match client.handle_packet(&pkt, now_ns) {
                DhcpAction::Send(out) => backend.send_dhcp(&target.name, &out)?,
                DhcpAction::LeaseAcquired(lease) => {
                    acquired = Some(lease);
                    break;
                }
                _ => {}
            }
        }
        if acquired.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
        now_ns = now_ns.saturating_add(25_000_000);
        if let DhcpAction::Send(out) = client.tick(now_ns) {
            backend.send_dhcp(&target.name, &out)?;
        }
    }

    let lease = acquired.ok_or(kest_proto::Error::TimedOut)?;
    backend.set_ipv4(&target.name, Some(lease.cidr))?;
    if let Some(gw) = lease.router {
        let route = RouteEntry::default_via(gw, &target.name, 100)?;
        backend.set_default_route(Some(route))?;
    }
    drop(backend);

    let mut dns = DnsConfig::default();
    for s in &lease.dns_servers {
        let _ = dns.add_server(*s);
    }
    let _ = pal.write_atomic(
        DEFAULT_RESOLV_CONF_PATH,
        dns.render_resolv_conf().as_bytes(),
    );

    let mut tx = session.store_mut().begin();
    tx.set("net.status", OwnedStateValue::text("online")?)?;
    tx.set(
        "net.default_iface",
        OwnedStateValue::text(target.name.clone())?,
    )?;
    tx.set("net.ipv4", OwnedStateValue::text(lease.cidr.to_string())?)?;
    if let Some(gw) = lease.router {
        tx.set("net.gateway", OwnedStateValue::text(gw.to_string())?)?;
    }
    let _ = session.store_mut().commit(pal, tx)?;

    let gw_s = lease
        .router
        .map_or_else(|| String::from("none"), |g| g.to_string());
    let dns_s = lease
        .dns_servers
        .first()
        .map_or_else(|| String::from("none"), ToString::to_string);
    Ok(format!(
        "NET_DHCP_OK iface={} ipv4={} gw={gw_s} dns={dns_s}",
        target.name, lease.cidr
    ))
}

fn run_live_pty_exec(
    program: &str,
    args: &[&str],
    session: &mut DesktopSession,
) -> kest_proto::Result<String> {
    let mut pty = LinuxPty::spawn(program, args, &[], 24, 80)?;
    let mut captured = Vec::new();
    let mut buf = [0u8; 1024];
    for _ in 0..80 {
        match pty.read(&mut buf) {
            Ok(0) => {
                if !captured.is_empty() {
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Ok(n) => captured.extend_from_slice(&buf[..n]),
            Err(kest_proto::Error::WouldBlock) => {
                if !captured.is_empty() {
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }
    if let Some(term) = session.focused_terminal_mut() {
        term.feed(&captured);
    }
    let text = String::from_utf8_lossy(&captured);
    let first = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_owned();
    Ok(format!("PTY_OK bytes={} first={first}", captured.len()))
}

fn run_live_wayland_client_test<P: Storage + Clock>(
    client_bin: &str,
    session: &mut DesktopSession,
    renderer: &mut Renderer,
    pal: &mut P,
) -> kest_proto::Result<String> {
    let sock_path = "/run/wayland-0";
    let _ = std::fs::remove_file(sock_path);
    let mut srv = WaylandSocketServer::bind(sock_path)?;
    srv.server_mut().set_output_size(
        renderer.framebuffer().width() as i32,
        renderer.framebuffer().height() as i32,
    );

    let mut child = std::process::Command::new(client_bin)
        .env("WAYLAND_SOCKET_PATH", sock_path)
        .spawn()
        .map_err(|_| kest_proto::Error::Io)?;

    let before_windows = session.window_count();
    let mut mapped_and_committed = false;
    for _ in 0..120 {
        srv.poll_io()?;
        let rep = session
            .compositor_mut()
            .sync_wayland(srv.server_mut(), pal)?;
        let _ = srv.flush_all();
        if session.window_count() > before_windows && rep.textures_uploaded > 0 {
            mapped_and_committed = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let mut client_pixels = 0usize;
    if mapped_and_committed {
        let _ = session.render_to_renderer(renderer, pal)?;
        let fb = renderer.framebuffer();
        for y in 0..fb.height() {
            for x in 0..fb.width() {
                if let Some((r, g, b)) = fb.get_pixel_rgb(x, y)
                    && r == 0x00
                    && g == 0xC8
                    && b == 0x96
                {
                    client_pixels += 1;
                }
            }
        }
    }

    let _ = child.wait();
    if !mapped_and_committed || client_pixels == 0 {
        return Err(kest_proto::Error::TimedOut);
    }
    Ok(format!(
        "WAYLAND_CLIENT_OK windows={} client_pixels={client_pixels}",
        session.window_count()
    ))
}

fn run_bench_frames<P: Storage + Clock>(
    count: usize,
    session: &mut DesktopSession,
    renderer: &mut Renderer,
    pal: &mut P,
) -> kest_proto::Result<String> {
    let w = renderer.framebuffer().width();
    let h = renderer.framebuffer().height();
    let mut scratch_fb = kest_gfx::Framebuffer::new(w, h)?;
    let mut raster_us = Vec::with_capacity(count);
    for _ in 0..count {
        let t0 = pal.now_monotonic_ns();
        let _ = session.render_to_framebuffer(&mut scratch_fb, pal)?;
        raster_us.push(pal.now_monotonic_ns().saturating_sub(t0) / 1_000);
    }
    raster_us.sort_unstable();

    let mut times_us = Vec::with_capacity(count);
    for _ in 0..count {
        renderer.damage_mut().invalidate_all();
        let t0 = pal.now_monotonic_ns();
        let _ = session.render_to_renderer(renderer, pal)?;
        times_us.push(pal.now_monotonic_ns().saturating_sub(t0) / 1_000);
    }
    times_us.sort_unstable();

    // Measure realistic partial-damage DRM/KMS frames (small 160x32 status-bar dirty rect).
    let mut damage_us = Vec::with_capacity(count);
    let partial = kest_gfx::Rect::new(0, 0, w.min(160), h.min(32));
    for _ in 0..count {
        renderer.damage_mut().add_rect(partial);
        let t0 = pal.now_monotonic_ns();
        let _ = session.render_to_renderer(renderer, pal)?;
        damage_us.push(pal.now_monotonic_ns().saturating_sub(t0) / 1_000);
    }
    damage_us.sort_unstable();

    let pct_of = |v: &[u64], p: usize| {
        v.get((v.len().saturating_sub(1) * p) / 100)
            .copied()
            .unwrap_or(0)
    };
    let ts0 = pal.now_monotonic_ns();
    let _ = session.toggle_theme_live(pal)?;
    let render_res = session.render_to_renderer(renderer, pal);
    let theme_switch_us = pal.now_monotonic_ns().saturating_sub(ts0) / 1_000;
    let _ = session.toggle_theme_live(pal);
    let _ = render_res?;
    Ok(format!(
        "BENCH_FRAMES_OK frames={count} p50_us={} p95_us={} p99_us={} max_us={} theme_switch_us={theme_switch_us} raster_p50_us={} raster_p99_us={} damage_p50_us={}",
        pct_of(&times_us, 50),
        pct_of(&times_us, 95),
        pct_of(&times_us, 99),
        times_us.last().copied().unwrap_or(0),
        pct_of(&raster_us, 50),
        pct_of(&raster_us, 99),
        pct_of(&damage_us, 50),
    ))
}

fn run_bench_core<P: Storage + Clock + Ipc + Power>(
    iters: usize,
    pal: &mut P,
) -> kest_proto::Result<String> {
    let pct_of = |v: &[u64], p: usize| {
        v.get((v.len().saturating_sub(1) * p) / 100)
            .copied()
            .unwrap_or(0)
    };

    // 1. Kernel IPC framed ping-pong round-trip latency (ns).
    let (ch_a, ch_b) = pal.create_channel()?;
    let mut ipc_ns = Vec::with_capacity(iters);
    let payload = [0x4Bu8; 64];
    let mut buf = [0u8; 128];
    let ipc_res: kest_proto::Result<()> = (|| {
        for _ in 0..iters {
            let t0 = pal.now_monotonic_ns();
            pal.send(ch_a, &payload)?;
            let n1 = pal.recv(ch_b, &mut buf)?;
            pal.send(ch_b, &buf[..n1])?;
            let n2 = pal.recv(ch_a, &mut buf)?;
            if n1 != payload.len() || n2 != payload.len() || buf[..n2] != payload {
                return Err(kest_proto::Error::CorruptFrame);
            }
            ipc_ns.push(pal.now_monotonic_ns().saturating_sub(t0));
        }
        Ok(())
    })();
    let _ = pal.close_channel(ch_a);
    let _ = pal.close_channel(ch_b);
    ipc_res?;
    ipc_ns.sort_unstable();

    // 2. Transactional StateStore durable atomic commit latency (us).
    let state_iters = (iters / 2).clamp(10, 200);
    let bench_path = "/tmp/kest-bench.kdb";
    let mut store = StateStore::open(pal, bench_path)?;
    let (slot_a, slot_b) = {
        let (a, b) = store.slot_paths();
        (a.to_owned(), b.to_owned())
    };
    let mut state_us = Vec::with_capacity(state_iters);
    let state_res: kest_proto::Result<()> = (|| {
        for i in 0..state_iters {
            let t0 = pal.now_monotonic_ns();
            let mut tx = store.begin();
            tx.set("bench.seq", OwnedStateValue::Int(i as i64))?;
            let _ = store.commit(pal, tx)?;
            state_us.push(pal.now_monotonic_ns().saturating_sub(t0) / 1_000);
        }
        Ok(())
    })();
    let _ = pal.remove_file(&slot_a);
    let _ = pal.remove_file(&slot_b);
    state_res?;
    state_us.sort_unstable();

    // 3. Kernel scheduler 1ms timer wakeup dispatch jitter (us) + sched_ext status.
    let sched_iters = 40usize;
    let mut jitter_us = Vec::with_capacity(sched_iters);
    for _ in 0..sched_iters {
        let t0 = pal.now_monotonic_ns();
        pal.sleep_ns(1_000_000);
        let elapsed_ns = pal.now_monotonic_ns().saturating_sub(t0);
        jitter_us.push(elapsed_ns.saturating_sub(1_000_000) / 1_000);
    }
    jitter_us.sort_unstable();
    let sched_ext = pal
        .sched_ext_state()
        .unwrap_or_else(|_| String::from("unavailable"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("_");
    let sched_ext = if sched_ext.is_empty() {
        String::from("unavailable")
    } else {
        sched_ext
    };

    Ok(format!(
        "BENCH_CORE_OK ipc_iters={iters} ipc_p50_ns={} ipc_p99_ns={} state_iters={state_iters} state_p50_us={} state_p99_us={} sched_jitter_p50_us={} sched_jitter_p99_us={} sched_ext={sched_ext}",
        pct_of(&ipc_ns, 50),
        pct_of(&ipc_ns, 99),
        pct_of(&state_us, 50),
        pct_of(&state_us, 99),
        pct_of(&jitter_us, 50),
        pct_of(&jitter_us, 99),
    ))
}

struct HogGuard {
    stop: Arc<AtomicBool>,
    hogs: Vec<thread::JoinHandle<()>>,
}

impl Drop for HogGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.hogs.drain(..) {
            let _ = h.join();
        }
    }
}

fn measure_contended_wakeup<P: Clock>(pal: &mut P, samples: usize) -> (u64, u64) {
    let n_cpus = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2);
    let n_hogs = (n_cpus * 4).max(8);
    let mut guard = HogGuard {
        stop: Arc::new(AtomicBool::new(false)),
        hogs: Vec::with_capacity(n_hogs),
    };
    for _ in 0..n_hogs {
        let flag = Arc::clone(&guard.stop);
        if let Ok(h) = thread::Builder::new().spawn(move || {
            let mut acc: u64 = 1;
            while !flag.load(Ordering::Relaxed) {
                acc = acc.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                std::hint::black_box(acc);
            }
        }) {
            guard.hogs.push(h);
        }
    }
    // Give CPU hogs a brief moment to saturate all vCPUs before sampling.
    pal.sleep_ns(5_000_000);
    let mut jitter_us = Vec::with_capacity(samples);
    let mut work: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..samples {
        let t0 = pal.now_monotonic_ns();
        pal.sleep_ns(1_000_000);
        let elapsed_ns = pal.now_monotonic_ns().saturating_sub(t0);
        jitter_us.push(elapsed_ns.saturating_sub(1_000_000) / 1_000);
        // Simulate a realistic ~0.9 ms interactive compositor frame burst under 4x-vCPU
        // background compile contention so fair-share EEVDF throttling is exercised identically
        // under EEVDF and `kest_scx`.
        for _ in 0..1_200_000u32 {
            work = work.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            std::hint::black_box(work);
        }
    }
    drop(guard);
    jitter_us.sort_unstable();
    let pct = |p: usize| {
        jitter_us
            .get((jitter_us.len().saturating_sub(1) * p) / 100)
            .copied()
            .unwrap_or(0)
    };
    (pct(50), pct(99))
}

struct ScxRestoreGuard<'a, P: Power> {
    pal: &'a mut P,
    restore_attached: bool,
}

impl<P: Power> Drop for ScxRestoreGuard<'_, P> {
    fn drop(&mut self) {
        if self.restore_attached {
            let _ = self.pal.attach_sched_ext();
        } else {
            let _ = self.pal.detach_sched_ext();
        }
    }
}

fn run_bench_scx<P: Clock + Power>(pal: &mut P) -> kest_proto::Result<String> {
    let was_attached = pal
        .sched_ext_state()
        .map(|s| s.starts_with("enabled:"))
        .unwrap_or(false);
    let guard = ScxRestoreGuard {
        pal,
        restore_attached: was_attached,
    };
    let _ = guard.pal.detach_sched_ext();
    let (eevdf_p50, eevdf_p99) = measure_contended_wakeup(guard.pal, 40);
    let st = guard.pal.attach_sched_ext()?;
    let (scx_p50, scx_p99) = measure_contended_wakeup(guard.pal, 40);
    drop(guard);
    let clean_st = st.split_whitespace().collect::<Vec<_>>().join("_");
    let clean_st = if clean_st.is_empty() {
        String::from("unavailable")
    } else {
        clean_st
    };
    Ok(format!(
        "BENCH_SCX_OK sched_ext={clean_st} eevdf_p50_us={eevdf_p50} eevdf_p99_us={eevdf_p99} scx_p50_us={scx_p50} scx_p99_us={scx_p99}"
    ))
}

/// Synthesize an unsigned 8-bit mono PCM sine wave (`AFMT_U8`, center=128, peak=110).
pub fn synthesize_sine_u8(hz: u32, duration_ms: u32, sample_rate: u32) -> Vec<u8> {
    let total_samples = ((u64::from(sample_rate) * u64::from(duration_ms)) / 1000) as usize;
    let mut out = Vec::with_capacity(total_samples);
    let freq = f64::from(hz);
    let sr = f64::from(sample_rate);
    for i in 0..total_samples {
        let phase = TAU * freq * (i as f64) / sr;
        let sample = (128.0 + 110.0 * phase.sin()).round().clamp(0.0, 255.0) as u8;
        out.push(sample);
    }
    out
}

/// Write synthesized PCM bytes to `/dev/dsp`.
pub fn write_dsp_tone(pcm_u8: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open("/dev/dsp")?;
    f.write_all(pcm_u8)?;
    f.flush()
}

/// Result of reading a length-bounded line from a serial stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadFrame {
    Eof,
    TooLong,
    Line,
}

fn discard_until_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}

/// Read a single `\n`-delimited line bounded to `max_bytes` (stripping trailing `\r\n`).
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<ReadFrame> {
    buf.clear();
    let limit = (max_bytes + 1) as u64;
    let n = reader.take(limit).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(ReadFrame::Eof);
    }
    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        if buf.len() > max_bytes {
            return Ok(ReadFrame::TooLong);
        }
        return Ok(ReadFrame::Line);
    }
    if buf.len() > max_bytes {
        discard_until_newline(reader)?;
        return Ok(ReadFrame::TooLong);
    }
    Ok(ReadFrame::Line)
}

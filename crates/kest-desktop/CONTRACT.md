# `kest-desktop` Contract

## 1. Responsibility
Integrates Kest's desktop stack (`kest-state`, `kest-store`, `kest-cap`, `kest-apps`, `kest-cli`, `kest-gfx`, `kest-wayland`, `kest-compositor`, `kest-shell`, and `kest-term`) into a single deterministic `DesktopSession` library and static-musl KVM desktop binary supporting live zero-restart theme switching, evdev keyboard + pointer routing, live `kest-net`/`kest-audio` telemetry, interactive `kest` CLI + PTY terminal execution, and deterministic `./kest look` scenes.

## 2. Public Interface & Invariants
- Public API:
  - Session (`session.rs`): `DesktopSession` (`boot()`, `session_id()`, `render_to_framebuffer()`, `render_to_renderer()`, `tick_idle()`, `toggle_theme_live()`, `set_theme_live()`, `handle_evdev_key()`, `handle_evdev_key_event()`, `handle_pointer_motion()`, `handle_pointer_button()`, `cursor_pos()`, `exec_terminal_line()`, `pump_pty_output()`, `gpu_probe_summary()`, `setup_scene()`, `open_terminal_window()`, `focused_terminal_text_line()`, `sync_wayland()`, `validate_wcag_all()`, `frame_count()`, `restarts()`, `theme_mode()`, `window_count()`, `compositor()`, `shell()`, `store()`, `wayland()`, `broker()`, `focused_terminal()`), `SceneKind`, `PRIMARY_BANNER`, `INSPECTOR_BANNER`, `theme_label()`
  - Runtime protocol & mounts (`protocol.rs`): `DesktopMounts`, `setup_mounts()`, `clean_shutdown()`, `EvdevEvent`, `EvdevInput`, `EvdevReader`, `CommandOutcome`, `handle_serial_command()`, `handle_serial_command_interactive()`, `read_bounded_line()`, `ReadFrame`, `synthesize_sine_u8()`, `write_dsp_tone()`, `backend_kind_str()`, `DESKTOP_READY_PREFIX`, `INIT_READY_BANNER`, `MAX_LINE_BYTES`
  - Binaries (`main.rs`, `bin/kest-wl-client.rs`): Static-musl PID 1 / Linux desktop entrypoint opening `Renderer::open_best_available`, booting `DesktopSession`, emitting `KEST_DESKTOP_READY` + `KEST_INIT_READY`, and serving the serial protocol (including `WAYLAND_CLIENT_TEST`) or interactive evdev session (`KEST_DESKTOP_INTERACTIVE=1`), plus standalone external Wayland client `kest-wl-client` (`memfd` + `SCM_RIGHTS` over `/run/wayland-0`).
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]` in `src/lib.rs`, `src/main.rs`, and `src/bin/kest-wl-client.rs`; zero third-party crates; zero `libc`, `rustix`, `nix`, `/proc`, or `/sys` accesses. All OS mounts, storage durability, clock, and poweroff go strictly through `kest-pal`, and display scanout goes strictly through `kest-gfx::Renderer`.
- Invariant 2 (Zero-restart live theming & WCAG 2.1): Theme, layout, scale, and gap mutations commit through `kest-state` and apply live to `DesktopShell`, `Compositor`, and embedded `kest-term` terminals with `restarts == 0`, while validating `ThemePalette::validate_wcag()` and `TermTheme::validate_contrast()`.
- Invariant 3 (Deterministic verification scenes): All scene modes (`desktop_dark_shell`, `desktop_live_theme_switch`, `desktop_launcher_and_tiling`) render bit-for-bit deterministically across runs, and planted pixel-bug variants (`desktop_bug_dark`, `desktop_bug_theme`, `desktop_bug_launcher`) guarantee detectable visual diffs.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-store`, `kest-cap`, `kest-net`, `kest-apps`, `kest-cli`, `kest-gfx`, `kest-wayland`, `kest-compositor`, `kest-shell`, `kest-term`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock`, `Storage`, `Power`, `Net`, `Ipc` (plus `LinuxPal` / `SimPal`)

## 4. Explicit Non-Goals & Runtime Scope Disclosures
- Low-level DRM/KMS ioctls, Wayland wire encoding, VT100 parsing, or shell widget layout (owned by `kest-gfx`, `kest-wayland`, `kest-term`, `kest-compositor`, and `kest-shell`).
- Multi-service process supervision or A/B slot management (owned by `kest-init` and `kest-store`).
- **Scanout backend:** In the static-musl initramfs (no dynamic Mesa `libEGL.so`/`libgbm.so` ICDs), display scanout uses `kest-gfx`'s deterministic SDF rasterizer presented over real Linux DRM/KMS dumb buffers (`virtio-gpu-pci`, `backend=drm-dumb`). Hardware GLES/Vulkan acceleration activates when dynamic userspace ICDs are present.
- **Interactive terminal, pointer, Wayland & telemetry:** Embedded `kest-term` windows execute in-process `kest-cli` commands (`exec_terminal_line`) and support `PtyBackend` pumping (`pump_pty_output`), while live `LinuxPty` child execution is exposed via `PTY_EXEC` in `protocol.rs`; evdev pointer events route to shell/compositor hit targets; status-bar network/audio telemetry is read from `kest-state` alongside live `Power::battery_status()` polling (omitting unmeasured sensors rather than fabricating values); and external Wayland clients connect over `/run/wayland-0`.

## 5. LOC Budget
LOC budget: 2700

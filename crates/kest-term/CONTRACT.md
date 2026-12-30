# `kest-term` Contract

## 1. Responsibility
Provides Kest's native VT100/ANSI terminal emulator: streaming VT/CSI/OSC/SGR/UTF-8 parser, symbolic-color grid with bounded scrollback and alternate screen, keyboard-to-VT input encoder, live-themed WCAG-verified `kest-gfx` renderer, deterministic `SimPty`, and audited Linux PTY backend.

## 2. Public Interface & Invariants
- Public API:
  - Parser (`parser.rs`): `VtParser`, `VtAction`, `CsiParam`, `CsiParams` (`MAX_CSI_PARAMS = 16`, `MAX_OSC_BYTES = 512`)
  - Grid (`grid.rs`): `TermColor`, `CellFlags`, `CellStyle`, `Cell`, `Grid` (`MIN_COLS..=MAX_COLS`, `MIN_ROWS..=MAX_ROWS`, `DEFAULT_MAX_SCROLLBACK = 2000`)
  - Terminal (`terminal.rs`): `Cursor`, `CursorStyle`, `Terminal` (`feed`, `resize`, `scroll_up`, `scroll_down`, `scroll_to_bottom`, `take_responses`, `visible_text`, `row_text`, `dirty_rows`, `clear_dirty`)
  - Input (`input.rs`): `KeyMods`, `TermKey`, `encode_key`, `encode_paste`
  - Theme & Renderer (`theme.rs`, `render.rs`): `TermTheme` (`dark()`, `light()`, `validate_contrast()`, `fg_bg_contrast_ratio()`), `MIN_CONTRAST_RATIO`, `resolve_color`, `render_terminal`, `grid_size_for_bounds`
  - PTY (`pty/mod.rs`): `PtyBackend`, `SimPty`, `LinuxPty`, `SlaveFd`, `Winsize`, `decode_wait_status`, Linux UAPI constants (`TIOCSWINSZ`, `TIOCGWINSZ`, `TIOCSPTLCK`, `TIOCGPTN`, `TIOCSCTTY`)
- Invariant 1 (Fuzz, paste & render safety): Streaming VT/UTF-8 parsing and arbitrary `resize()` calls never panic; grid bounds stay in `[1..=512] x [1..=256]`, scrollback `<= max_scrollback`, viewport history rows clamp to `cols`, bracketed paste strips all `ESC`/C1 CSI bytes before wrapping, and `render_terminal()` is transactional so `DrawList` stays valid on command-budget exhaustion.
- Invariant 2 (Live theme & WCAG contrast): Cells store symbolic `TermColor` (`DefaultFg`/`DefaultBg`/`Ansi`), so Dark <-> Light switching re-colors the screen and scrollback on the next frame without re-parsing; built-in themes enforce WCAG 2.1 contrast ratio `>= 4.5:1` on default fg/bg, cursor, and chrome pairs.
- Invariant 3 (Audited PTY unsafe/syscall boundary): `#![deny(unsafe_code)]` crate-wide; audited `unsafe` with adjacent `// SAFETY:` comments (raw Linux `x86_64` `asm!` PTY syscalls only) is restricted strictly to `crates/kest-term/src/pty/**` (pre-allowlisted in `tools/kest/budgets.toml` and `CONTRIBUTING.md`), with zero third-party crates, zero `libc`/`rustix`/`nix`, zero `/proc`/`/sys`, child signal reset & fd hygiene before `execve`, and bounded non-blocking `Drop` cleanup.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-gfx`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: none required at runtime; deterministic `SimPty` mirrors PAL simulation seams

## 4. Explicit Non-Goals
- Window management or Wayland compositor chrome (`kest-compositor`, `kest-shell`).
- Shell implementation, network protocols (SSH/telnet), ligature shaping engines, or third-party parser/PTY libraries.

## 5. LOC Budget
LOC budget: 3500

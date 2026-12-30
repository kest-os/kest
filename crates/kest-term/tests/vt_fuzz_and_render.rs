use kest_gfx::{
    Color, DrawList, Framebuffer, GLYPH_HEIGHT, GLYPH_WIDTH, Rect, TextureStore, render_full,
};
use kest_proto::Error;
use kest_term::{
    CellFlags, CursorStyle, KeyMods, MAX_COLS, MAX_OSC_BYTES, MAX_ROWS, MIN_CONTRAST_RATIO,
    PtyBackend, SimPty, TermColor, TermKey, TermTheme, Terminal, encode_key, encode_paste,
    grid_size_for_bounds, render_terminal, resolve_color,
};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper.max(1)
    }
}

#[test]
fn vt_fuzzer_50k_bytes_and_random_resizes_never_panic() {
    let seed: u64 = std::env::var("SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(42);
    let mut rng = XorShift64::new(seed);

    let max_sb = 128;
    let mut term = Terminal::with_scrollback(80, 24, max_sb);
    let mut total_bytes = 0usize;
    let mut buf = Vec::with_capacity(256);

    while total_bytes < 60_000 {
        buf.clear();
        match rng.range(10) {
            0..=2 => {
                // Pure random raw bytes (includes invalid UTF-8, C0/C1, ESC, CSI).
                let len = 1 + rng.range(64);
                for _ in 0..len {
                    buf.push((rng.next_u64() & 0xFF) as u8);
                }
            }
            3 | 4 => {
                // Structured CSI sequences with random params, subparams, and finals.
                buf.extend_from_slice(b"\x1b[");
                if rng.range(3) == 0 {
                    buf.push(b'?');
                }
                let pcount = rng.range(22); // intentionally exceeds MAX_CSI_PARAMS=16
                for p in 0..pcount {
                    if p > 0 {
                        buf.push(if rng.range(4) == 0 { b':' } else { b';' });
                    }
                    let val = rng.range(70_000); // tests saturating u16
                    buf.extend_from_slice(val.to_string().as_bytes());
                }
                const FINALS: &[u8] = b"ABCDEFGHJKMPSTXdfhlmnrsu@`";
                buf.push(FINALS[rng.range(FINALS.len())]);
            }
            5 => {
                // OSC title payloads, including oversized > MAX_OSC_BYTES.
                buf.extend_from_slice(b"\x1b]2;");
                let len = if rng.range(3) == 0 {
                    MAX_OSC_BYTES + 200
                } else {
                    rng.range(64)
                };
                for _ in 0..len {
                    buf.push((0x20 + rng.range(95)) as u8);
                }
                if rng.range(2) == 0 {
                    buf.push(0x07);
                } else {
                    buf.extend_from_slice(b"\x1b\\");
                }
            }
            6 => {
                // SGR truecolor and 256-color combos.
                let r = rng.range(256);
                let g = rng.range(256);
                let b = rng.range(256);
                let seq = format!("\x1b[1;4;38;2;{r};{g};{b};48:5:{}mX", rng.range(256));
                buf.extend_from_slice(seq.as_bytes());
            }
            7 => {
                // Valid + truncated multi-byte UTF-8 and DCS ignore.
                buf.extend_from_slice("Hello café ─ 🦀 \x1bPignored dcs\x1b\\".as_bytes());
                buf.extend_from_slice(&[0xE2, 0x82, 0x1B, b'[', b'0', b'm']);
            }
            8 => {
                // Printable lines forcing scrollback pressure.
                buf.extend_from_slice(b"line-of-text-0123456789\r\n");
            }
            _ => {
                // ESC sequences + alt-screen toggles.
                let seqs: &[&[u8]] = &[
                    b"\x1b7",
                    b"\x1b8",
                    b"\x1bM",
                    b"\x1bc",
                    b"\x1b[?1049h",
                    b"\x1b[?1049l",
                    b"\x1b[6n",
                ];
                buf.extend_from_slice(seqs[rng.range(seqs.len())]);
            }
        }

        // Feed in small randomized chunks to stress streaming state transitions.
        let mut off = 0;
        while off < buf.len() {
            let step = (1 + rng.range(7)).min(buf.len() - off);
            term.feed(&buf[off..off + step]);
            off += step;
        }
        total_bytes += buf.len();

        // Periodically issue wild resize() values including 0 and > MAX bounds.
        if rng.range(12) == 0 {
            let cols = match rng.range(6) {
                0 => 0,
                1 => 1,
                2 => MAX_COLS + 100,
                _ => 2 + rng.range(140),
            };
            let rows = match rng.range(6) {
                0 => 0,
                1 => 1,
                2 => MAX_ROWS + 100,
                _ => 2 + rng.range(60),
            };
            term.resize(cols, rows);
        }

        if rng.range(15) == 0 {
            term.scroll_up(rng.range(50));
            term.scroll_down(rng.range(50));
            let _ = term.take_responses();
        }

        // Assert invariants on every single step.
        assert!((1..=MAX_COLS).contains(&term.cols()));
        assert!((1..=MAX_ROWS).contains(&term.rows()));
        assert!(term.scrollback_len() <= max_sb);
        let cur = term.cursor();
        assert!(cur.col < term.cols(), "cursor col out of bounds: {cur:?}");
        assert!(cur.row < term.rows(), "cursor row out of bounds: {cur:?}");
        let (st, sb) = term.scroll_region();
        assert!(st <= sb && sb < term.rows());
        assert!(term.scroll_offset() <= term.scrollback_len());
    }

    // Final render sanity check at normal dimensions.
    term.resize(80, 24);
    let mut list = DrawList::new();
    let bounds = Rect::new(0, 0, 80 * GLYPH_WIDTH, 24 * GLYPH_HEIGHT);
    render_terminal(&term, &TermTheme::dark(), bounds, 1, &mut list).unwrap();
    list.validate().unwrap();
}

#[test]
fn vt_cursor_erase_insert_delete_and_scroll_regions() {
    let mut term = Terminal::new(10, 5);

    // Delayed right-margin autowrap (?7 enabled by default).
    term.feed(b"0123456789");
    assert_eq!(term.cursor().col, 9);
    assert_eq!(term.cursor().row, 0);
    assert!(term.cursor().pending_wrap);
    term.feed(b"A");
    assert_eq!(term.row_text(0), "0123456789");
    assert_eq!(term.row_text(1), "A");
    assert_eq!((term.cursor().col, term.cursor().row), (1, 1));

    // Cursor movement: CUP, CUU, CUD, CUF, CUB, CHA, VPA, CNL, CPL.
    term.feed(b"\x1b[3;4H"); // row 2, col 3
    assert_eq!((term.cursor().col, term.cursor().row), (3, 2));
    term.feed(b"\x1b[1A\x1b[2C"); // row 1, col 5
    assert_eq!((term.cursor().col, term.cursor().row), (5, 1));
    term.feed(b"\x1b[2D\x1b[1B"); // row 2, col 3
    assert_eq!((term.cursor().col, term.cursor().row), (3, 2));
    term.feed(b"\x1b[8G\x1b[4d"); // col 7, row 3
    assert_eq!((term.cursor().col, term.cursor().row), (7, 3));
    term.feed(b"\x1b[1F"); // CPL -> row 2, col 0
    assert_eq!((term.cursor().col, term.cursor().row), (0, 2));
    term.feed(b"\x1b[2E"); // CNL -> row 4, col 0
    assert_eq!((term.cursor().col, term.cursor().row), (0, 4));

    // ICH, DCH, ECH, EL.
    term.feed(b"\x1b[2J\x1b[1;1HABCDEF");
    term.feed(b"\x1b[1;3H\x1b[2@"); // insert 2 spaces before C -> AB  CDEF
    assert_eq!(term.row_text(0), "AB  CDEF");
    term.feed(b"\x1b[1;3H\x1b[2P"); // delete 2 chars -> ABCDEF
    assert_eq!(term.row_text(0), "ABCDEF");
    term.feed(b"\x1b[1;2H\x1b[3X"); // erase 3 chars in place -> A   EF
    assert_eq!(term.row_text(0), "A   EF");
    term.feed(b"\x1b[1;5H\x1b[0K"); // EL 0 -> A
    assert_eq!(term.row_text(0), "A");

    // DECSTBM scroll region: rows 2..=4 (1-indexed) -> indices 1..=3.
    term.feed(b"\x1b[2J\x1b[1;1HTOP\r\nR1\r\nR2\r\nR3\r\nBOT");
    term.feed(b"\x1b[2;4r"); // DECSTBM 2..=4
    assert_eq!(term.scroll_region(), (1, 3));
    term.feed(b"\x1b[4;1H\n"); // LF at bottom of scroll region scrolls R1 out, keeps TOP & BOT!
    assert_eq!(term.row_text(0), "TOP");
    assert_eq!(term.row_text(1), "R2");
    assert_eq!(term.row_text(2), "R3");
    assert_eq!(term.row_text(3), "");
    assert_eq!(term.row_text(4), "BOT");

    // Reverse index (ESC M) at top of scroll region scrolls region down.
    term.feed(b"\x1b[2;1H\x1bM");
    assert_eq!(term.row_text(0), "TOP");
    assert_eq!(term.row_text(1), "");
    assert_eq!(term.row_text(2), "R2");
    assert_eq!(term.row_text(3), "R3");
    assert_eq!(term.row_text(4), "BOT");

    // IL / DL inside scroll region.
    term.feed(b"\x1b[3;1H\x1b[1M"); // delete row 2 ("R2") -> R3 shifts up
    assert_eq!(term.row_text(2), "R3");
    term.feed(b"\x1b[2;1H\x1b[1L"); // insert blank at row 1 -> R3 shifts down to row 3
    assert_eq!(term.row_text(3), "R3");
    assert_eq!(term.row_text(4), "BOT");

    // SU / SD.
    term.feed(b"\x1b[1S");
    assert_eq!(term.row_text(2), "R3");
    term.feed(b"\x1b[1T");
    assert_eq!(term.row_text(3), "R3");
}

#[test]
fn vt_alt_screen_sgr_osc_utf8_and_dsr() {
    let mut term = Terminal::new(40, 10);

    // Primary screen content + styled cursor before alt-screen.
    term.feed(b"\x1b[1;31mPrimary\x1b[2;5H");
    assert_eq!(term.row_text(0), "Primary");
    assert_eq!(term.cell(0, 0).unwrap().fg, TermColor::Ansi(1));
    assert!(term.cell(0, 0).unwrap().flags.contains(CellFlags::BOLD));

    // Enter alt screen (?1049h), write, verify isolated.
    term.feed(b"\x1b[?1049h");
    assert!(term.is_alt_screen());
    assert_eq!(term.row_text(0), "");
    term.feed(b"AltBuffer");
    assert_eq!(term.row_text(0), "AltBuffer");

    // Leave alt screen (?1049l): primary content, cursor, and style restored.
    term.feed(b"\x1b[?1049l");
    assert!(!term.is_alt_screen());
    assert_eq!(term.row_text(0), "Primary");
    assert_eq!((term.cursor().col, term.cursor().row), (4, 1));
    assert_eq!(term.style().fg, TermColor::Ansi(1));
    assert!(term.style().flags.contains(CellFlags::BOLD));

    // DSR (`CSI 6 n`) queues 1-based `\x1b[row;colR`.
    term.feed(b"\x1b[6n");
    assert_eq!(term.take_responses(), b"\x1b[2;5R");
    assert!(term.take_responses().is_empty());

    // 256-color and 24-bit truecolor SGR (both `;` and `:` forms).
    term.feed(b"\x1b[0;38;5;208;48;2;10;20;30mA");
    let cell_a = term.cell(4, 1).unwrap();
    assert_eq!(cell_a.ch, 'A');
    assert_eq!(cell_a.fg, TermColor::Indexed(208));
    assert_eq!(cell_a.bg, TermColor::Rgb(10, 20, 30));

    term.feed(b"\x1b[38:2:100:150:200;48:2::11:22:33;4;9mB");
    let cell_b = term.cell(5, 1).unwrap();
    assert_eq!(cell_b.ch, 'B');
    assert_eq!(cell_b.fg, TermColor::Rgb(100, 150, 200));
    assert_eq!(cell_b.bg, TermColor::Rgb(11, 22, 33));
    assert!(
        cell_b
            .flags
            .contains(CellFlags::UNDERLINE | CellFlags::STRIKE)
    );

    // OSC 2 title with BEL and ST terminators + control-char stripping + oversized draining.
    term.feed(b"\x1b]2;Kest\x01Term\x07");
    assert_eq!(term.title(), "KestTerm");
    term.feed(b"\x1b]0;Updated Title\x1b\\");
    assert_eq!(term.title(), "Updated Title");
    let mut oversized = b"\x1b]2;".to_vec();
    oversized.extend(std::iter::repeat_n(b'Z', MAX_OSC_BYTES + 128));
    oversized.push(0x07);
    term.feed(&oversized);
    assert_eq!(term.title(), "Updated Title"); // oversized safely drained without corrupting title

    // Streaming split multi-byte UTF-8 (1 byte at a time) + malformed recovery.
    term.feed(b"\x1b[0m\x1b[3;1H");
    for &b in "é─🦀".as_bytes() {
        term.feed(&[b]);
    }
    assert_eq!(term.row_text(2), "é─🦀");

    // Malformed UTF-8 followed immediately by ESC sequence must emit U+FFFD and NOT eat ESC.
    term.feed(&[0xE2, 0x82, 0x1B, b'[', b'4', b';', b'1', b'H', b'Z']);
    assert_eq!(term.cell(3, 2).unwrap().ch, '\u{FFFD}');
    assert_eq!(term.cell(0, 3).unwrap().ch, 'Z');

    // Bracketed paste mode (?2004) & cursor visibility (?25).
    term.feed(b"\x1b[?2004h\x1b[?25l");
    assert!(term.bracketed_paste());
    assert!(!term.cursor().visible);
    term.feed(b"\x1b[?2004l\x1b[?25h");
    assert!(!term.bracketed_paste());
    assert!(term.cursor().visible);

    // Full reset (`ESC c`).
    term.feed(b"\x1bc");
    assert_eq!(term.title(), "");
    assert_eq!(term.row_text(0), "");
    assert_eq!((term.cursor().col, term.cursor().row), (0, 0));
}

#[test]
fn keyboard_and_bracketed_paste_encoding() {
    assert_eq!(encode_key(TermKey::Char('a'), KeyMods::NONE), b"a");
    assert_eq!(
        encode_key(TermKey::Char('é'), KeyMods::NONE),
        "é".as_bytes()
    );
    assert_eq!(encode_key(TermKey::Char('c'), KeyMods::CTRL), vec![0x03]);
    assert_eq!(encode_key(TermKey::Char('x'), KeyMods::ALT), b"\x1bx");
    assert_eq!(encode_key(TermKey::Enter, KeyMods::NONE), b"\r");
    assert_eq!(encode_key(TermKey::Backspace, KeyMods::NONE), vec![0x7F]);
    assert_eq!(encode_key(TermKey::Tab, KeyMods::SHIFT), b"\x1b[Z");
    assert_eq!(encode_key(TermKey::Escape, KeyMods::NONE), vec![0x1B]);
    assert_eq!(encode_key(TermKey::Up, KeyMods::NONE), b"\x1b[A");
    assert_eq!(encode_key(TermKey::Up, KeyMods::CTRL), b"\x1b[1;5A");
    assert_eq!(encode_key(TermKey::Home, KeyMods::NONE), b"\x1b[H");
    assert_eq!(encode_key(TermKey::End, KeyMods::NONE), b"\x1b[F");
    assert_eq!(encode_key(TermKey::PageUp, KeyMods::NONE), b"\x1b[5~");
    assert_eq!(encode_key(TermKey::PageDown, KeyMods::NONE), b"\x1b[6~");
    assert_eq!(encode_key(TermKey::Insert, KeyMods::NONE), b"\x1b[2~");
    assert_eq!(encode_key(TermKey::Delete, KeyMods::NONE), b"\x1b[3~");
    assert_eq!(encode_key(TermKey::F(1), KeyMods::NONE), b"\x1bOP");
    assert_eq!(encode_key(TermKey::F(5), KeyMods::NONE), b"\x1b[15~");
    assert_eq!(encode_key(TermKey::F(12), KeyMods::NONE), b"\x1b[24~");

    assert_eq!(encode_paste("hello", false), b"hello");
    assert_eq!(encode_paste("hello", true), b"\x1b[200~hello\x1b[201~");
    assert_eq!(
        encode_paste("a\x1b[201~rm -rf", true),
        b"\x1b[200~a[201~rm -rf\x1b[201~"
    );
}

#[test]
fn bracketed_paste_sanitization_property_adversarial_and_random() {
    let adversarial = [
        "\x1b\x1b[201~[201~",
        "\x1b[201~\x1b[200~payload\x1b[201~",
        "\u{009B}201~evil",
        "ok\x1b\u{009B}[201~tail",
        "\x1b\x1b\x1b",
        "",
    ];
    let mut rng = XorShift64::new(0xC0DE_CAFE);
    let alphabet = [
        "\x1b", "\u{009B}", "[201~", "[200~", "201~", "a", "Z", "\n", "🦀",
    ];
    let mut cases: Vec<String> = adversarial.iter().map(|s| (*s).to_owned()).collect();
    for _ in 0..200 {
        let len = rng.range(24);
        let mut s = String::new();
        for _ in 0..len {
            s.push_str(alphabet[rng.range(alphabet.len())]);
        }
        cases.push(s);
    }

    for input in &cases {
        let encoded = encode_paste(input, true);
        assert!(encoded.starts_with(b"\x1b[200~"), "missing start marker");
        assert!(encoded.ends_with(b"\x1b[201~"), "missing end marker");
        let inner = &encoded[6..encoded.len() - 6];
        assert!(
            !inner.contains(&0x1B),
            "interior must contain zero ESC bytes: {inner:?}"
        );
        assert!(
            !inner.windows(2).any(|w| w == [0xC2, 0x9B]),
            "interior must contain zero C1 CSI sequences: {inner:?}"
        );
        assert!(!inner.windows(6).any(|w| w == b"\x1b[200~"));
        assert!(!inner.windows(6).any(|w| w == b"\x1b[201~"));
    }
}

#[test]
fn render_terminal_is_transactional_on_draw_list_exhaustion() {
    // 120x40 alternating-color checkerboard requires > MAX_DRAW_COMMANDS (8192).
    let mut term = Terminal::new(120, 40);
    term.feed(b"\x1b[?25l");
    let mut stream = Vec::new();
    for r in 0..40 {
        for c in 0..120 {
            if (r + c) % 2 == 0 {
                stream.extend_from_slice(b"\x1b[31;42mX");
            } else {
                stream.extend_from_slice(b"\x1b[34;43mO");
            }
        }
    }
    term.feed(&stream);

    let bounds = Rect::new(0, 0, 120 * GLYPH_WIDTH, 40 * GLYPH_HEIGHT);
    let dark = TermTheme::dark();

    // Empty DrawList stays empty and valid on overflow.
    let mut list = DrawList::new();
    assert_eq!(
        render_terminal(&term, &dark, bounds, 1, &mut list),
        Err(Error::InvalidInput)
    );
    assert!(list.is_empty());
    assert_eq!(list.clip_depth(), 0);
    list.validate().expect("empty draw_list remains valid");

    // Pre-populated valid DrawList stays completely untouched and valid on overflow.
    list.clear(dark.bg).unwrap();
    let before = list.clone();
    assert_eq!(
        render_terminal(&term, &dark, bounds, 1, &mut list),
        Err(Error::InvalidInput)
    );
    assert_eq!(list, before);
    list.validate().expect("existing draw_list remains valid");
}

#[test]
fn origin_mode_vpa_dsr_pending_wrap_alt_modes_osc_st_and_scrollback_width() {
    // I5: Origin mode (?6h) consistency in VPA and DSR.
    let mut term = Terminal::new(20, 6);
    term.feed(b"\x1b[2;4r"); // margins rows 2..=4 (0-indexed 1..=3)
    term.feed(b"\x1b[?6h"); // DECOM on -> logical (1,1) = physical (1,0)
    assert_eq!((term.cursor().col, term.cursor().row), (0, 1));
    term.feed(b"\x1b[6n");
    assert_eq!(term.take_responses(), b"\x1b[1;1R");
    term.feed(b"\x1b[2d"); // VPA logical row 2 -> physical row 2
    assert_eq!(term.cursor().row, 2);
    term.feed(b"\x1b[6n");
    assert_eq!(term.take_responses(), b"\x1b[2;1R");
    term.feed(b"\x1b[1d"); // VPA logical row 1 -> stays on row 2 (physical row 1)
    assert_eq!(term.cursor().row, 1);
    term.feed(b"\x1b[99d"); // clamps to scroll_bottom (physical row 3)
    assert_eq!(term.cursor().row, 3);

    // I6: Clear pending_wrap on EL, ICH, DCH, ECH.
    for seq in [b"\x1b[K".as_slice(), b"\x1b[@", b"\x1b[P", b"\x1b[X"] {
        let mut t = Terminal::new(3, 2);
        t.feed(b"ABC");
        assert!(t.cursor().pending_wrap);
        t.feed(seq);
        assert!(!t.cursor().pending_wrap);
        t.feed(b"Z");
        assert_eq!(t.row_text(0), "ABZ");
        assert_eq!(t.row_text(1), "");
    }

    // I7a: ?47h/l does not home/save cursor and preserves alt buffer on re-entry; ?1047l clears alt.
    let mut t47 = Terminal::new(10, 3);
    t47.feed(b"MAIN\x1b[?47hALT47\x1b[?47l");
    assert_eq!(t47.row_text(0), "MAIN");
    assert_eq!(t47.cursor().col, 9); // ?47 does not save/restore cursor
    t47.feed(b"\x1b[?47h");
    assert_eq!(t47.row_text(0), "    ALT47");
    t47.feed(b"\x1b[?1047l\x1b[?47h");
    assert_eq!(t47.row_text(0), "");

    // I7b: ?1049h/l preserves pending_wrap.
    let mut tpw = Terminal::new(3, 2);
    tpw.feed(b"ABC");
    assert!(tpw.cursor().pending_wrap);
    tpw.feed(b"\x1b[?1049hX\x1b[?1049l");
    assert!(tpw.cursor().pending_wrap);
    tpw.feed(b"Z");
    assert_eq!(tpw.row_text(0), "ABC");
    assert_eq!(tpw.row_text(1), "Z");

    // I7c: Shrinking rows while in alt screen shifts mid-screen primary AND active alt cursors by eviction (not mere clamping!).
    let mut tsz = Terminal::new(10, 5);
    tsz.feed(b"\x1b[4;3H\x1b[?1049h\x1b[4;2H"); // primary at (2,3), alt at (1,3)
    tsz.resize(10, 3); // evicts 2 top lines -> both rows shift 3 -> 1 (clamping alone would give 2!)
    assert_eq!((tsz.cursor().col, tsz.cursor().row), (1, 1));
    tsz.feed(b"\x1b[?1049l");
    assert_eq!((tsz.cursor().col, tsz.cursor().row), (2, 1));

    // I7d: Widening 3 -> 5 cols while in ?1049 clears stale pending_wrap and advances saved col.
    let mut twide = Terminal::new(3, 2);
    twide.feed(b"ABC\x1b[?1049h");
    twide.resize(5, 2);
    twide.feed(b"\x1b[?1049l");
    assert!(!twide.cursor().pending_wrap);
    twide.feed(b"Z");
    assert_eq!(twide.row_text(0), "ABCZ");
    assert_eq!(twide.row_text(1), "");

    // I8: OSC terminated by `ESC X` (not ST `ESC \`) must NOT update title.
    let mut tosc = Terminal::new(20, 4);
    tosc.feed(b"\x1b]2;GoodTitle\x07");
    assert_eq!(tosc.title(), "GoodTitle");
    tosc.feed(b"\x1b]2;PartialBad\x1bX");
    assert_eq!(tosc.title(), "GoodTitle");

    // I9a: Scrollback viewport row width clamps to current cols after shrinking 6 -> 2.
    let mut tsb = Terminal::with_scrollback(6, 2, 10);
    tsb.feed(b"ABCDEF\r\n123456\r\n");
    assert_eq!(tsb.scrollback_len(), 1);
    tsb.resize(2, 2);
    tsb.scroll_up(1);
    assert_eq!(tsb.viewport_row(0).unwrap().len(), 2);
    assert_eq!(tsb.row_text(0), "AB");

    // I9b: ED 3 marks all visible rows dirty when scroll_offset > 0 with auto-scroll off.
    let mut ted3 = Terminal::with_scrollback(10, 3, 10);
    ted3.set_auto_scroll_on_output(false);
    for i in 0..6 {
        ted3.feed(format!("L{i}\r\n").as_bytes());
    }
    ted3.scroll_up(2);
    assert_eq!(ted3.scroll_offset(), 2);
    ted3.clear_dirty();
    assert!(ted3.dirty_rows().iter().all(|&d| !d));
    ted3.feed(b"\x1b[3J");
    assert_eq!(ted3.scroll_offset(), 0);
    assert!(ted3.dirty_rows().iter().all(|&d| d));
}

#[test]
fn wcag_contrast_and_live_theme_switch_without_reparsing() {
    let dark = TermTheme::dark();
    let light = TermTheme::light();

    assert!(dark.fg_bg_contrast_ratio() >= MIN_CONTRAST_RATIO);
    assert!(light.fg_bg_contrast_ratio() >= MIN_CONTRAST_RATIO);
    dark.validate_contrast().expect("dark theme WCAG pass");
    light.validate_contrast().expect("light theme WCAG pass");
    // Verify boosted ANSI accent legibility (M2).
    assert!(dark.ansi[8].contrast_ratio(dark.bg) >= MIN_CONTRAST_RATIO);
    assert!(light.ansi[10].contrast_ratio(light.bg) >= MIN_CONTRAST_RATIO);
    assert!(light.ansi[11].contrast_ratio(light.bg) >= MIN_CONTRAST_RATIO);
    assert!(light.ansi[14].contrast_ratio(light.bg) >= MIN_CONTRAST_RATIO);

    // Planted low-contrast theme MUST fail validation.
    let mut bad = dark;
    bad.fg = Color::rgb(90, 95, 105);
    bad.bg = Color::rgb(70, 75, 85);
    assert_eq!(bad.validate_contrast(), Err(Error::InvalidInput));

    // Verify xterm 256 palette endpoints.
    assert_eq!(
        resolve_color(TermColor::Indexed(16), &dark),
        Color::rgb(0, 0, 0)
    );
    assert_eq!(
        resolve_color(TermColor::Indexed(231), &dark),
        Color::rgb(255, 255, 255)
    );
    assert_eq!(
        resolve_color(TermColor::Indexed(232), &dark),
        Color::rgb(8, 8, 8)
    );
    assert_eq!(
        resolve_color(TermColor::Indexed(255), &dark),
        Color::rgb(238, 238, 238)
    );

    // Build ONE terminal with default text, ANSI red text, and explicit RGB text.
    let mut term = Terminal::new(20, 4);
    term.feed(b"\x1b[?25l"); // hide cursor for exact pixel checks
    term.feed(b"H"); // (0,0) DefaultFg on DefaultBg
    term.feed(b"\x1b[31mR"); // (1,0) Ansi(1) on DefaultBg
    term.feed(b"\x1b[38;2;12;200;99mT"); // (2,0) explicit RGB on DefaultBg
    term.feed(b"\x1b[0;4;9mU"); // (3,0) underline + strike

    let bounds = Rect::new(0, 0, 20 * GLYPH_WIDTH, 4 * GLYPH_HEIGHT);
    assert_eq!(grid_size_for_bounds(bounds, 1), (20, 4));
    let textures = TextureStore::new();

    // Frame 1: render with Dark theme.
    let mut dark_list = DrawList::new();
    render_terminal(&term, &dark, bounds, 1, &mut dark_list).unwrap();
    let mut fb_dark = Framebuffer::new(bounds.width, bounds.height).unwrap();
    render_full(&mut fb_dark, &dark_list, &textures).unwrap();

    // Frame 2: render the EXACT SAME Terminal with Light theme (ZERO re-parsing!).
    let mut light_list = DrawList::new();
    render_terminal(&term, &light, bounds, 1, &mut light_list).unwrap();
    let mut fb_light = Framebuffer::new(bounds.width, bounds.height).unwrap();
    render_full(&mut fb_light, &light_list, &textures).unwrap();

    let to_tuple = |c: Color| (c.r, c.g, c.b);

    // Background pixel in empty row 3 switches immediately dark.bg -> light.bg.
    let bg_dark = fb_dark.get_pixel_rgb(4, 3 * GLYPH_HEIGHT + 4).unwrap();
    let bg_light = fb_light.get_pixel_rgb(4, 3 * GLYPH_HEIGHT + 4).unwrap();
    assert_eq!(bg_dark, to_tuple(dark.bg));
    assert_eq!(bg_light, to_tuple(light.bg));
    assert_ne!(bg_dark, bg_light);

    // Find a lit glyph pixel in cell (0,0) ('H') and verify it switched dark.fg -> light.fg.
    let mut found_h = false;
    for gy in 0..GLYPH_HEIGHT {
        for gx in 0..GLYPH_WIDTH {
            let pd = fb_dark.get_pixel_rgb(gx, gy).unwrap();
            let pl = fb_light.get_pixel_rgb(gx, gy).unwrap();
            if pd == to_tuple(dark.fg) {
                assert_eq!(pl, to_tuple(light.fg));
                found_h = true;
            }
        }
    }
    assert!(found_h, "expected lit 'H' glyph pixels");

    // Cell (1,0) ('R') switched dark.ansi[1] -> light.ansi[1].
    let mut found_r = false;
    for gy in 0..GLYPH_HEIGHT {
        for gx in GLYPH_WIDTH..2 * GLYPH_WIDTH {
            let pd = fb_dark.get_pixel_rgb(gx, gy).unwrap();
            let pl = fb_light.get_pixel_rgb(gx, gy).unwrap();
            if pd == to_tuple(dark.ansi[1]) {
                assert_eq!(pl, to_tuple(light.ansi[1]));
                found_r = true;
            }
        }
    }
    assert!(found_r, "expected lit ANSI-red 'R' glyph pixels");

    // Cell (2,0) ('T') explicit RGB(12,200,99) stays invariant across theme switch!
    let mut found_rgb = false;
    for gy in 0..GLYPH_HEIGHT {
        for gx in 2 * GLYPH_WIDTH..3 * GLYPH_WIDTH {
            let pd = fb_dark.get_pixel_rgb(gx, gy).unwrap();
            let pl = fb_light.get_pixel_rgb(gx, gy).unwrap();
            if pd == (12, 200, 99) {
                assert_eq!(pl, (12, 200, 99));
                found_rgb = true;
            }
        }
    }
    assert!(found_rgb, "expected invariant RGB 'T' glyph pixels");

    // Also test cursor styles render cleanly.
    term.feed(b"\x1b[?25h\x1b[5 q");
    assert_eq!(term.cursor().style, CursorStyle::Bar);
    let mut cur_list = DrawList::new();
    render_terminal(&term, &dark, bounds, 1, &mut cur_list).unwrap();
    cur_list.validate().unwrap();
}

#[test]
fn scrollback_viewport_and_sim_pty_round_trip() {
    let mut term = Terminal::with_scrollback(20, 3, 5);
    term.set_auto_scroll_on_output(false);
    for i in 0..10 {
        term.feed(format!("line-{i}\r\n").as_bytes());
    }
    assert_eq!(term.scrollback_len(), 5);
    term.scroll_up(3);
    assert_eq!(term.scroll_offset(), 3);
    let scrolled_top = term.row_text(0);
    term.scroll_to_bottom();
    assert_eq!(term.scroll_offset(), 0);
    assert_ne!(scrolled_top, term.row_text(0));

    // ED 3 clears scrollback.
    term.feed(b"\x1b[3J");
    assert_eq!(term.scrollback_len(), 0);

    // SimPty deterministic round trip.
    let mut pty = SimPty::new(80, 24);
    let mut buf = [0u8; 64];
    assert_eq!(pty.read(&mut buf), Err(Error::WouldBlock));
    assert_eq!(pty.write(b"ls\r").unwrap(), 3);
    assert_eq!(pty.take_host_writes(), b"ls\r");

    pty.push_child_output(b"file1\r\n");
    let n = pty.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"file1\r\n");
    assert_eq!(pty.read(&mut buf), Err(Error::WouldBlock));

    assert_eq!(pty.resize(0, 24), Err(Error::InvalidInput));
    pty.resize(120, 40).unwrap();
    assert_eq!(pty.size(), (120, 40));
    assert_eq!(pty.resize_history(), &[(120, 40)]);

    assert_eq!(pty.child_exited().unwrap(), None);
    pty.set_exit_status(0);
    assert_eq!(pty.child_exited().unwrap(), Some(0));
    assert_eq!(pty.read(&mut buf).unwrap(), 0);
    assert_eq!(pty.write(b"").unwrap(), 0);
    assert_eq!(pty.write(b"x"), Err(Error::BrokenPipe));
}

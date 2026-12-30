//! Keyboard-to-VT100/xterm input encoder and bracketed paste wrapper.

/// Active keyboard modifier state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyMods {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
}

impl KeyMods {
    pub const NONE: Self = Self {
        shift: false,
        alt: false,
        ctrl: false,
    };
    pub const SHIFT: Self = Self {
        shift: true,
        alt: false,
        ctrl: false,
    };
    pub const ALT: Self = Self {
        shift: false,
        alt: true,
        ctrl: false,
    };
    pub const CTRL: Self = Self {
        shift: false,
        alt: false,
        ctrl: true,
    };

    #[inline]
    pub const fn any(self) -> bool {
        self.shift || self.alt || self.ctrl
    }

    /// Xterm CSI modifier parameter (`1 + shift + 2*alt + 4*ctrl`).
    #[inline]
    pub const fn xterm_param(self) -> u8 {
        1 + (self.shift as u8) + ((self.alt as u8) << 1) + ((self.ctrl as u8) << 2)
    }
}

/// Logical terminal key event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TermKey {
    Char(char),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    /// Function key `F1` through `F12`.
    F(u8),
}

fn encode_csi_letter(final_ch: char, mods: KeyMods) -> Vec<u8> {
    if mods.any() {
        format!("\x1b[1;{}{}", mods.xterm_param(), final_ch).into_bytes()
    } else {
        vec![0x1B, b'[', final_ch as u8]
    }
}

fn encode_csi_tilde(code: u8, mods: KeyMods) -> Vec<u8> {
    if mods.any() {
        format!("\x1b[{};{}~", code, mods.xterm_param()).into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

fn encode_ctrl_char(ch: char) -> Option<u8> {
    match ch {
        '@' | ' ' => Some(0x00),
        'a'..='z' => Some((ch as u8) - b'a' + 1),
        'A'..='Z' => Some((ch as u8) - b'A' + 1),
        '[' => Some(0x1B),
        '\\' => Some(0x1C),
        ']' => Some(0x1D),
        '^' => Some(0x1E),
        '_' => Some(0x1F),
        '?' => Some(0x7F),
        _ => None,
    }
}

/// Encode a logical [`TermKey`] + [`KeyMods`] into VT100/xterm PTY input bytes.
pub fn encode_key(key: TermKey, mods: KeyMods) -> Vec<u8> {
    match key {
        TermKey::Char(ch) => {
            let mut out = Vec::with_capacity(5);
            if mods.alt {
                out.push(0x1B);
            }
            if mods.ctrl
                && let Some(ctrl_byte) = encode_ctrl_char(ch)
            {
                out.push(ctrl_byte);
                return out;
            }
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            out.extend_from_slice(s.as_bytes());
            out
        }
        TermKey::Enter => {
            if mods.alt {
                vec![0x1B, b'\r']
            } else {
                vec![b'\r']
            }
        }
        TermKey::Backspace => {
            let b = if mods.ctrl { 0x08 } else { 0x7F };
            if mods.alt { vec![0x1B, b] } else { vec![b] }
        }
        TermKey::Tab => {
            if mods.shift {
                b"\x1b[Z".to_vec()
            } else if mods.alt {
                vec![0x1B, b'\t']
            } else {
                vec![b'\t']
            }
        }
        TermKey::Escape => vec![0x1B],
        TermKey::Up => encode_csi_letter('A', mods),
        TermKey::Down => encode_csi_letter('B', mods),
        TermKey::Right => encode_csi_letter('C', mods),
        TermKey::Left => encode_csi_letter('D', mods),
        TermKey::Home => encode_csi_letter('H', mods),
        TermKey::End => encode_csi_letter('F', mods),
        TermKey::Insert => encode_csi_tilde(2, mods),
        TermKey::Delete => encode_csi_tilde(3, mods),
        TermKey::PageUp => encode_csi_tilde(5, mods),
        TermKey::PageDown => encode_csi_tilde(6, mods),
        TermKey::F(n) => match n {
            1..=4 => {
                let letter = (b'P' + (n - 1)) as char;
                if mods.any() {
                    format!("\x1b[1;{}{}", mods.xterm_param(), letter).into_bytes()
                } else {
                    vec![0x1B, b'O', letter as u8]
                }
            }
            5 => encode_csi_tilde(15, mods),
            6 => encode_csi_tilde(17, mods),
            7 => encode_csi_tilde(18, mods),
            8 => encode_csi_tilde(19, mods),
            9 => encode_csi_tilde(20, mods),
            10 => encode_csi_tilde(21, mods),
            11 => encode_csi_tilde(23, mods),
            12 => encode_csi_tilde(24, mods),
            _ => Vec::new(),
        },
    }
}

/// Encode pasted text, optionally wrapping in xterm bracketed paste (`CSI 200 ~` .. `CSI 201 ~`).
///
/// When bracketed paste is active, strips every `ESC` (`0x1B`) and C1 CSI (`U+009B`) from the
/// payload before wrapping so crafted nested sequences can never inject premature end-brackets
/// or escape sequences.
pub fn encode_paste(text: &str, bracketed: bool) -> Vec<u8> {
    if !bracketed {
        return text.as_bytes().to_vec();
    }
    let mut out = Vec::with_capacity(text.len() + 12);
    out.extend_from_slice(b"\x1b[200~");
    let mut buf = [0u8; 4];
    for ch in text.chars() {
        if ch == '\x1b' || ch == '\u{009B}' {
            continue;
        }
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    out.extend_from_slice(b"\x1b[201~");
    out
}

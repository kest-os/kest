//! Streaming pure-Rust VT100/ANSI/CSI/OSC/SGR parser with incremental UTF-8 decoding.

/// Maximum number of `;`-separated CSI parameters accepted per sequence.
pub const MAX_CSI_PARAMS: usize = 16;

/// Maximum number of `:`-separated sub-parameters accepted per CSI parameter.
pub const MAX_CSI_SUBPARAMS: usize = 6;

/// Maximum buffered OSC payload length in bytes before draining safely.
pub const MAX_OSC_BYTES: usize = 512;

const MAX_INTERMEDIATES: usize = 2;

/// Single CSI parameter with optional `:`-separated sub-parameters (e.g. `38:2:r:g:b`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CsiParam {
    pub value: u16,
    pub present: bool,
    pub subs: [u16; MAX_CSI_SUBPARAMS],
    pub sub_present: [bool; MAX_CSI_SUBPARAMS],
    pub sub_len: u8,
}

impl CsiParam {
    const EMPTY: Self = Self {
        value: 0,
        present: false,
        subs: [0; MAX_CSI_SUBPARAMS],
        sub_present: [false; MAX_CSI_SUBPARAMS],
        sub_len: 0,
    };

    #[inline]
    pub const fn value_or(self, default: u16) -> u16 {
        if self.present { self.value } else { default }
    }

    #[inline]
    pub const fn sub_or(self, idx: usize, default: u16) -> u16 {
        if idx < self.sub_len as usize && self.sub_present[idx] {
            self.subs[idx]
        } else {
            default
        }
    }
}

/// Bounded stack-allocated CSI parameter list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CsiParams {
    params: [CsiParam; MAX_CSI_PARAMS],
    len: u8,
    overflowed: bool,
}

impl Default for CsiParams {
    fn default() -> Self {
        Self::new()
    }
}

impl CsiParams {
    pub const fn new() -> Self {
        Self {
            params: [CsiParam::EMPTY; MAX_CSI_PARAMS],
            len: 0,
            overflowed: false,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    #[inline]
    pub fn as_slice(&self) -> &[CsiParam] {
        &self.params[..self.len as usize]
    }

    #[inline]
    pub fn get(&self, idx: usize) -> Option<CsiParam> {
        (idx < self.len as usize).then(|| self.params[idx])
    }

    /// Parameter `idx` value if present and non-zero, else `default`.
    #[inline]
    pub fn param_nonzero_or(&self, idx: usize, default: u16) -> u16 {
        match self.get(idx) {
            Some(p) if p.present && p.value != 0 => p.value,
            _ => default,
        }
    }

    /// Parameter `idx` value if present (including `0`), else `default`.
    #[inline]
    pub fn param_or(&self, idx: usize, default: u16) -> u16 {
        match self.get(idx) {
            Some(p) if p.present => p.value,
            _ => default,
        }
    }
}

/// High-level action emitted by [`VtParser::feed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtAction<'a> {
    Print(char),
    Execute(u8),
    EscDispatch {
        intermediates: [u8; MAX_INTERMEDIATES],
        intermediate_len: u8,
        final_byte: u8,
    },
    CsiDispatch {
        params: &'a CsiParams,
        private: Option<u8>,
        intermediates: [u8; MAX_INTERMEDIATES],
        intermediate_len: u8,
        final_byte: u8,
    },
    OscDispatch(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ground,
    Escape,
    EscapeIntermediate,
    CsiEntry,
    CsiParam,
    CsiIntermediate,
    CsiIgnore,
    OscString,
    OscEscape,
    DcsIgnore,
    DcsEscape,
}

#[derive(Clone, Debug, Default)]
struct Utf8Decoder {
    buf: [u8; 4],
    len: u8,
    expected: u8,
}

impl Utf8Decoder {
    fn reset(&mut self) {
        self.len = 0;
        self.expected = 0;
    }

    fn flush_incomplete(&mut self, emit: &mut impl FnMut(VtAction<'_>)) {
        if self.expected > 0 {
            self.reset();
            emit(VtAction::Print('\u{FFFD}'));
        }
    }

    fn push_high_byte(&mut self, byte: u8, emit: &mut impl FnMut(VtAction<'_>)) {
        if self.expected == 0 {
            let exp = match byte {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => {
                    emit(VtAction::Print('\u{FFFD}'));
                    return;
                }
            };
            self.buf[0] = byte;
            self.len = 1;
            self.expected = exp;
            return;
        }
        if (byte & 0xC0) != 0x80 {
            self.reset();
            emit(VtAction::Print('\u{FFFD}'));
            self.push_high_byte(byte, emit);
            return;
        }
        if self.len == 1 {
            let valid = match self.buf[0] {
                0xE0 => (0xA0..=0xBF).contains(&byte),
                0xED => (0x80..=0x9F).contains(&byte),
                0xF0 => (0x90..=0xBF).contains(&byte),
                0xF4 => (0x80..=0x8F).contains(&byte),
                _ => true,
            };
            if !valid {
                self.reset();
                emit(VtAction::Print('\u{FFFD}'));
                return;
            }
        }
        self.buf[self.len as usize] = byte;
        self.len += 1;
        if self.len == self.expected {
            let ch = core::str::from_utf8(&self.buf[..self.len as usize])
                .ok()
                .and_then(|s| s.chars().next())
                .unwrap_or('\u{FFFD}');
            self.reset();
            emit(VtAction::Print(ch));
        }
    }
}

/// Streaming VT100/ANSI/CSI/OSC state machine.
#[derive(Clone, Debug)]
pub struct VtParser {
    state: State,
    utf8: Utf8Decoder,
    private: Option<u8>,
    intermediates: [u8; MAX_INTERMEDIATES],
    intermediate_len: u8,
    csi: CsiParams,
    in_subparam: bool,
    cur_sub_idx: usize,
    osc_buf: [u8; MAX_OSC_BYTES],
    osc_len: usize,
    osc_overflow: bool,
}

impl Default for VtParser {
    fn default() -> Self {
        Self::new()
    }
}

impl VtParser {
    pub const fn new() -> Self {
        Self {
            state: State::Ground,
            utf8: Utf8Decoder {
                buf: [0; 4],
                len: 0,
                expected: 0,
            },
            private: None,
            intermediates: [0; MAX_INTERMEDIATES],
            intermediate_len: 0,
            csi: CsiParams::new(),
            in_subparam: false,
            cur_sub_idx: 0,
            osc_buf: [0; MAX_OSC_BYTES],
            osc_len: 0,
            osc_overflow: false,
        }
    }

    pub fn reset(&mut self) {
        self.state = State::Ground;
        self.utf8.reset();
        self.clear_seq();
        self.osc_len = 0;
        self.osc_overflow = false;
    }

    fn clear_seq(&mut self) {
        self.private = None;
        self.intermediates = [0; MAX_INTERMEDIATES];
        self.intermediate_len = 0;
        self.csi = CsiParams::new();
        self.in_subparam = false;
        self.cur_sub_idx = 0;
    }

    fn push_intermediate(&mut self, byte: u8) {
        if (self.intermediate_len as usize) < MAX_INTERMEDIATES {
            self.intermediates[self.intermediate_len as usize] = byte;
            self.intermediate_len += 1;
        }
    }

    fn ensure_current_param(&mut self) -> Option<usize> {
        if self.csi.overflowed {
            return None;
        }
        if self.csi.len == 0 {
            self.csi.len = 1;
        }
        Some((self.csi.len - 1) as usize)
    }

    fn push_csi_digit(&mut self, digit: u8) {
        let Some(idx) = self.ensure_current_param() else {
            return;
        };
        let d = u16::from(digit - b'0');
        let p = &mut self.csi.params[idx];
        if self.in_subparam {
            if self.cur_sub_idx < MAX_CSI_SUBPARAMS {
                p.subs[self.cur_sub_idx] = p.subs[self.cur_sub_idx]
                    .saturating_mul(10)
                    .saturating_add(d);
                p.sub_present[self.cur_sub_idx] = true;
                p.sub_len = p.sub_len.max((self.cur_sub_idx + 1) as u8);
            }
        } else {
            p.value = p.value.saturating_mul(10).saturating_add(d);
            p.present = true;
        }
    }

    fn push_csi_sub_sep(&mut self) {
        let Some(idx) = self.ensure_current_param() else {
            return;
        };
        let p = &mut self.csi.params[idx];
        if !self.in_subparam {
            self.in_subparam = true;
            self.cur_sub_idx = 0;
        } else {
            self.cur_sub_idx = self.cur_sub_idx.saturating_add(1);
        }
        if self.cur_sub_idx < MAX_CSI_SUBPARAMS {
            p.sub_len = p.sub_len.max((self.cur_sub_idx + 1) as u8);
        }
    }

    fn push_csi_param_sep(&mut self) {
        if self.csi.overflowed {
            return;
        }
        if self.csi.len == 0 {
            self.csi.len = 1;
        }
        if (self.csi.len as usize) < MAX_CSI_PARAMS {
            self.csi.len += 1;
            self.in_subparam = false;
            self.cur_sub_idx = 0;
        } else {
            self.csi.overflowed = true;
        }
    }

    fn dispatch_osc(&mut self, emit: &mut impl FnMut(VtAction<'_>)) {
        if !self.osc_overflow {
            emit(VtAction::OscDispatch(&self.osc_buf[..self.osc_len]));
        }
        self.osc_len = 0;
        self.osc_overflow = false;
    }

    fn dispatch_csi(&mut self, final_byte: u8, emit: &mut impl FnMut(VtAction<'_>)) {
        emit(VtAction::CsiDispatch {
            params: &self.csi,
            private: self.private,
            intermediates: self.intermediates,
            intermediate_len: self.intermediate_len,
            final_byte,
        });
    }

    /// Feed an arbitrary byte slice into the streaming parser, invoking `emit` for each event.
    pub fn feed(&mut self, bytes: &[u8], mut emit: impl FnMut(VtAction<'_>)) {
        for &byte in bytes {
            self.advance(byte, &mut emit);
        }
    }

    fn advance(&mut self, byte: u8, emit: &mut impl FnMut(VtAction<'_>)) {
        if self.state == State::OscEscape {
            if byte == b'\\' {
                self.dispatch_osc(emit);
                self.state = State::Ground;
                return;
            }
            // Non-ST byte after ESC inside OSC: discard incomplete OSC without dispatching.
            self.osc_len = 0;
            self.osc_overflow = false;
            self.clear_seq();
            if byte == 0x18 || byte == 0x1A {
                self.state = State::Ground;
                return;
            }
            if byte == 0x1B {
                self.state = State::Escape;
                return;
            }
            self.state = State::Escape;
            self.handle_escape(byte, emit);
            return;
        }
        if self.state == State::DcsEscape {
            self.state = match byte {
                b'\\' | 0x18 | 0x1A => State::Ground,
                0x1B => State::DcsEscape,
                _ => State::DcsIgnore,
            };
            return;
        }
        if byte == 0x18 || byte == 0x1A {
            self.utf8.flush_incomplete(emit);
            self.clear_seq();
            self.osc_len = 0;
            self.osc_overflow = false;
            self.state = State::Ground;
            return;
        }
        if byte == 0x1B {
            self.utf8.flush_incomplete(emit);
            self.state = match self.state {
                State::OscString => State::OscEscape,
                State::DcsIgnore => State::DcsEscape,
                _ => {
                    self.clear_seq();
                    State::Escape
                }
            };
            return;
        }

        match self.state {
            State::Ground => {
                if byte >= 0x80 {
                    self.utf8.push_high_byte(byte, emit);
                } else {
                    self.utf8.flush_incomplete(emit);
                    match byte {
                        0x00..=0x1F => emit(VtAction::Execute(byte)),
                        0x20..=0x7E => emit(VtAction::Print(byte as char)),
                        _ => {}
                    }
                }
            }
            State::Escape => self.handle_escape(byte, emit),
            State::EscapeIntermediate => match byte {
                0x00..=0x1F => emit(VtAction::Execute(byte)),
                0x20..=0x2F => self.push_intermediate(byte),
                0x30..=0x7E => {
                    emit(VtAction::EscDispatch {
                        intermediates: self.intermediates,
                        intermediate_len: self.intermediate_len,
                        final_byte: byte,
                    });
                    self.state = State::Ground;
                }
                _ => self.state = State::Ground,
            },
            State::CsiEntry | State::CsiParam => self.handle_csi(byte, emit),
            State::CsiIntermediate => match byte {
                0x00..=0x1F => emit(VtAction::Execute(byte)),
                0x20..=0x2F => self.push_intermediate(byte),
                0x40..=0x7E => {
                    self.dispatch_csi(byte, emit);
                    self.state = State::Ground;
                }
                0x7F => {}
                _ => self.state = State::CsiIgnore,
            },
            State::CsiIgnore => match byte {
                0x40..=0x7E => self.state = State::Ground,
                0x00..=0x1F => emit(VtAction::Execute(byte)),
                _ => {}
            },
            State::OscString => {
                if byte == 0x07 {
                    self.dispatch_osc(emit);
                    self.state = State::Ground;
                } else if !self.osc_overflow {
                    if self.osc_len < MAX_OSC_BYTES {
                        self.osc_buf[self.osc_len] = byte;
                        self.osc_len += 1;
                    } else {
                        self.osc_overflow = true;
                    }
                }
            }
            State::DcsIgnore => {}
            State::OscEscape | State::DcsEscape => unreachable!(),
        }
    }

    fn handle_escape(&mut self, byte: u8, emit: &mut impl FnMut(VtAction<'_>)) {
        match byte {
            0x00..=0x1F => emit(VtAction::Execute(byte)),
            0x20..=0x2F => {
                self.push_intermediate(byte);
                self.state = State::EscapeIntermediate;
            }
            b'[' => {
                self.clear_seq();
                self.state = State::CsiEntry;
            }
            b']' => {
                self.osc_len = 0;
                self.osc_overflow = false;
                self.state = State::OscString;
            }
            b'P' | b'X' | b'^' | b'_' => self.state = State::DcsIgnore,
            0x30..=0x7E => {
                emit(VtAction::EscDispatch {
                    intermediates: self.intermediates,
                    intermediate_len: self.intermediate_len,
                    final_byte: byte,
                });
                self.state = State::Ground;
            }
            _ => self.state = State::Ground,
        }
    }

    fn handle_csi(&mut self, byte: u8, emit: &mut impl FnMut(VtAction<'_>)) {
        let is_entry = self.state == State::CsiEntry;
        match byte {
            0x00..=0x1F => emit(VtAction::Execute(byte)),
            0x20..=0x2F => {
                self.push_intermediate(byte);
                self.state = State::CsiIntermediate;
            }
            b'0'..=b'9' => {
                self.push_csi_digit(byte);
                self.state = State::CsiParam;
            }
            b';' => {
                self.push_csi_param_sep();
                self.state = State::CsiParam;
            }
            b':' => {
                self.push_csi_sub_sep();
                self.state = State::CsiParam;
            }
            b'<'..=b'?' if is_entry => {
                self.private = Some(byte);
                self.state = State::CsiParam;
            }
            0x40..=0x7E => {
                self.dispatch_csi(byte, emit);
                self.state = State::Ground;
            }
            0x7F => {}
            _ => self.state = State::CsiIgnore,
        }
    }
}

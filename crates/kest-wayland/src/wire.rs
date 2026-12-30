//! Strict Wayland little-endian wire codec with per-message ancillary fd batching.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;

use kest_proto::{Error, Result};

/// Fixed size of every Wayland wire message header in bytes (`object_id` + `size_and_opcode`).
pub const WIRE_HEADER_LEN: usize = 8;
/// Maximum single Wayland wire message size in bytes (8-byte header + up to 65,524-byte payload).
pub const MAX_WIRE_MSG_BYTES: usize = 65_532;
/// Maximum length in bytes of a single decoded string (including trailing NUL).
pub const MAX_WIRE_STRING_LEN: usize = 4_096;
/// Maximum length in bytes of a single decoded array argument.
pub const MAX_WIRE_ARRAY_LEN: usize = 16_384;
/// Maximum number of ancillary file descriptors per single wire message.
pub const MAX_WIRE_FDS: usize = 8;
/// Maximum aggregate queued bytes held inside a single [`WireEncoder`].
pub const MAX_ENCODER_BYTES: usize = 2 * 1024 * 1024;
/// Maximum aggregate queued file descriptors held inside a single [`WireEncoder`].
pub const MAX_ENCODER_FDS: usize = 256;

/// Wayland signed 24.8 fixed-point number (`wl_fixed_t`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WlFixed(i32);

impl WlFixed {
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> i32 {
        self.0
    }
    pub const fn from_i32(v: i32) -> Self {
        Self(v.saturating_mul(256))
    }
    pub const fn to_i32_trunc(self) -> i32 {
        self.0 / 256
    }
    pub fn from_f64(v: f64) -> Self {
        Self((v * 256.0).round().clamp(i32::MIN as f64, i32::MAX as f64) as i32)
    }
    pub fn to_f64(self) -> f64 {
        (self.0 as f64) / 256.0
    }
}

/// Ancillary file descriptor passed over Wayland wire framing.
#[derive(Debug)]
pub enum WireFd {
    Os(OwnedFd),
    Sim(u32),
}

/// Single encoded Wayland wire message keeping its bytes and ancillary fds paired.
#[derive(Debug)]
pub struct EncodedMsg {
    pub bytes: Vec<u8>,
    pub fds: Vec<WireFd>,
}

/// Decoded 8-byte Wayland wire header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireHeader {
    pub object_id: u32,
    pub opcode: u16,
    pub size: u16,
}

fn valid_frame_size(n: usize) -> bool {
    (WIRE_HEADER_LEN..=MAX_WIRE_MSG_BYTES).contains(&n) && n.is_multiple_of(4)
}

impl WireHeader {
    pub fn encode(self) -> Result<[u8; WIRE_HEADER_LEN]> {
        if !valid_frame_size(self.size as usize) {
            return Err(Error::InvalidInput);
        }
        let mut out = [0u8; WIRE_HEADER_LEN];
        out[0..4].copy_from_slice(&self.object_id.to_le_bytes());
        out[4..8]
            .copy_from_slice(&(((self.size as u32) << 16) | (self.opcode as u32)).to_le_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < WIRE_HEADER_LEN {
            return Err(Error::CorruptFrame);
        }
        let object_id = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let word = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let (opcode, size) = ((word & 0xFFFF) as u16, (word >> 16) as u16);
        if !valid_frame_size(size as usize) {
            return Err(Error::CorruptFrame);
        }
        Ok(Self {
            object_id,
            opcode,
            size,
        })
    }
}

/// Inspect a stream buffer and return the length of the next complete Wayland message,
/// `Ok(None)` if incomplete, or `Err(Error::CorruptFrame)` if header is invalid.
pub fn peek_frame_len(buf: &[u8]) -> Result<Option<usize>> {
    if buf.len() < WIRE_HEADER_LEN {
        return Ok(None);
    }
    let size = WireHeader::decode(buf)?.size as usize;
    Ok((buf.len() >= size).then_some(size))
}

#[inline]
fn ceil4(n: usize) -> Result<usize> {
    n.checked_add(3).map(|v| v & !3).ok_or(Error::CorruptFrame)
}

/// Little-endian Wayland message encoder with per-message `(bytes, fds)` framing.
///
/// Enforces [`MAX_WIRE_FDS`] per individual message so arbitrary sequences of 1-FD messages
/// can be queued without hitting cumulative batch caps.
#[derive(Debug, Default)]
pub struct WireEncoder {
    msgs: Vec<EncodedMsg>,
    total_bytes: usize,
    total_fds: usize,
}

impl WireEncoder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_empty(&self) -> bool {
        self.msgs.is_empty()
    }
    pub fn byte_len(&self) -> usize {
        self.total_bytes
    }
    pub fn fd_count(&self) -> usize {
        self.total_fds
    }

    /// Take queued encoded messages preserving per-message byte/fd pairing.
    pub fn take_messages(&mut self) -> Vec<EncodedMsg> {
        self.total_bytes = 0;
        self.total_fds = 0;
        core::mem::take(&mut self.msgs)
    }

    /// Flatten all queued messages into `(bytes, fds)`.
    pub fn take(&mut self) -> (Vec<u8>, Vec<WireFd>) {
        let mut bytes = Vec::with_capacity(self.total_bytes);
        let mut fds = Vec::with_capacity(self.total_fds);
        for mut m in self.take_messages() {
            bytes.extend_from_slice(&m.bytes);
            fds.append(&mut m.fds);
        }
        (bytes, fds)
    }

    /// Encode one complete message atomically; rolls back completely on error.
    pub fn message<F>(&mut self, object_id: u32, opcode: u16, write_args: F) -> Result<()>
    where
        F: FnOnce(&mut MsgWriter<'_>) -> Result<()>,
    {
        let mut buf = vec![0u8; WIRE_HEADER_LEN];
        let mut fds = Vec::new();
        let mut writer = MsgWriter {
            buf: &mut buf,
            fds: &mut fds,
        };
        write_args(&mut writer)?;
        let msg_len = buf.len();
        if !(WIRE_HEADER_LEN..=MAX_WIRE_MSG_BYTES).contains(&msg_len) || !msg_len.is_multiple_of(4)
        {
            return Err(Error::InvalidInput);
        }
        let next_bytes = self
            .total_bytes
            .checked_add(msg_len)
            .ok_or(Error::Unavailable)?;
        let next_fds = self
            .total_fds
            .checked_add(fds.len())
            .ok_or(Error::Unavailable)?;
        if next_bytes > MAX_ENCODER_BYTES || next_fds > MAX_ENCODER_FDS {
            return Err(Error::Unavailable);
        }
        let hdr = WireHeader {
            object_id,
            opcode,
            size: msg_len as u16,
        }
        .encode()?;
        buf[..WIRE_HEADER_LEN].copy_from_slice(&hdr);
        self.total_bytes = next_bytes;
        self.total_fds = next_fds;
        self.msgs.push(EncodedMsg { bytes: buf, fds });
        Ok(())
    }
}

/// Argument writer scoped to a single Wayland wire message.
pub struct MsgWriter<'a> {
    buf: &'a mut Vec<u8>,
    fds: &'a mut Vec<WireFd>,
}

impl MsgWriter<'_> {
    pub fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn put_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn put_fixed(&mut self, v: WlFixed) {
        self.put_i32(v.raw());
    }
    pub fn put_object(&mut self, id: u32) {
        self.put_u32(id);
    }
    pub fn put_new_id(&mut self, id: u32) {
        self.put_u32(id);
    }

    fn put_padded(&mut self, data: &[u8], nul: bool) {
        let len = data.len() + usize::from(nul);
        self.put_u32(len as u32);
        self.buf.extend_from_slice(data);
        if nul {
            self.buf.push(0);
        }
        self.buf.resize(self.buf.len() + ((4 - (len % 4)) % 4), 0);
    }

    pub fn put_string(&mut self, s: &str) -> Result<()> {
        if s.as_bytes().contains(&0) || s.len() + 1 > MAX_WIRE_STRING_LEN {
            return Err(Error::InvalidInput);
        }
        self.put_padded(s.as_bytes(), true);
        Ok(())
    }

    pub fn put_opt_string(&mut self, s: Option<&str>) -> Result<()> {
        match s {
            Some(v) => self.put_string(v),
            None => {
                self.put_u32(0);
                Ok(())
            }
        }
    }

    pub fn put_array(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_WIRE_ARRAY_LEN {
            return Err(Error::InvalidInput);
        }
        self.put_padded(data, false);
        Ok(())
    }

    pub fn put_u32_array(&mut self, items: &[u32]) -> Result<()> {
        let byte_len = items.len().checked_mul(4).ok_or(Error::InvalidInput)?;
        if byte_len > MAX_WIRE_ARRAY_LEN {
            return Err(Error::InvalidInput);
        }
        self.put_u32(byte_len as u32);
        for &item in items {
            self.put_u32(item);
        }
        Ok(())
    }

    pub fn put_fd(&mut self, fd: WireFd) -> Result<()> {
        if self.fds.len() >= MAX_WIRE_FDS {
            return Err(Error::InvalidInput);
        }
        self.fds.push(fd);
        Ok(())
    }
}

/// Strict little-endian Wayland single-message decoder.
pub struct WireDecoder<'a> {
    header: WireHeader,
    payload: &'a [u8],
    cursor: usize,
    fds: &'a mut VecDeque<WireFd>,
}

impl<'a> WireDecoder<'a> {
    /// Decode the first frame at the start of `frame` (allowing trailing bytes in the buffer).
    pub fn new(frame: &'a [u8], fds: &'a mut VecDeque<WireFd>) -> Result<Self> {
        let header = WireHeader::decode(frame)?;
        let size = header.size as usize;
        if frame.len() < size {
            return Err(Error::CorruptFrame);
        }
        Ok(Self {
            header,
            payload: &frame[WIRE_HEADER_LEN..size],
            cursor: 0,
            fds,
        })
    }

    /// Decode a buffer containing exactly one message (rejects any trailing bytes).
    pub fn exact(frame: &'a [u8], fds: &'a mut VecDeque<WireFd>) -> Result<Self> {
        let dec = Self::new(frame, fds)?;
        if frame.len() != dec.header.size as usize {
            return Err(Error::CorruptFrame);
        }
        Ok(dec)
    }

    pub fn header(&self) -> WireHeader {
        self.header
    }
    pub fn remaining(&self) -> usize {
        self.payload.len() - self.cursor
    }

    fn take_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.cursor.checked_add(n).ok_or(Error::CorruptFrame)?;
        let slice = self
            .payload
            .get(self.cursor..end)
            .ok_or(Error::CorruptFrame)?;
        self.cursor = end;
        Ok(slice)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take_bytes(4)?.try_into().unwrap()))
    }
    pub fn read_i32(&mut self) -> Result<i32> {
        Ok(self.read_u32()? as i32)
    }
    pub fn read_fixed(&mut self) -> Result<WlFixed> {
        Ok(WlFixed::from_raw(self.read_i32()?))
    }
    pub fn read_object(&mut self) -> Result<u32> {
        self.read_u32()
    }
    pub fn read_new_id(&mut self) -> Result<u32> {
        self.read_u32()
    }

    pub fn read_opt_string(&mut self) -> Result<Option<String>> {
        let raw_len = self.read_u32()? as usize;
        if raw_len == 0 {
            return Ok(None);
        }
        if raw_len > MAX_WIRE_STRING_LEN {
            return Err(Error::CorruptFrame);
        }
        let bytes = self.take_bytes(ceil4(raw_len)?)?;
        if bytes[raw_len - 1] != 0 || bytes[..raw_len - 1].contains(&0) {
            return Err(Error::CorruptFrame);
        }
        core::str::from_utf8(&bytes[..raw_len - 1])
            .map(|s| Some(s.to_string()))
            .map_err(|_| Error::CorruptFrame)
    }

    pub fn read_string(&mut self) -> Result<String> {
        self.read_opt_string()?.ok_or(Error::CorruptFrame)
    }

    pub fn read_array(&mut self) -> Result<Vec<u8>> {
        let raw_len = self.read_u32()? as usize;
        if raw_len > MAX_WIRE_ARRAY_LEN {
            return Err(Error::CorruptFrame);
        }
        let padded = ceil4(raw_len)?;
        let bytes = self.take_bytes(padded)?;
        Ok(bytes[..raw_len].to_vec())
    }

    pub fn read_u32_array(&mut self) -> Result<Vec<u32>> {
        let raw = self.read_array()?;
        if !raw.len().is_multiple_of(4) {
            return Err(Error::CorruptFrame);
        }
        Ok(raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect())
    }

    pub fn read_fd(&mut self) -> Result<WireFd> {
        self.fds.pop_front().ok_or(Error::CorruptFrame)
    }

    pub fn finish(self) -> Result<()> {
        if self.cursor == self.payload.len() {
            Ok(())
        } else {
            Err(Error::CorruptFrame)
        }
    }
}

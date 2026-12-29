//! Deterministic zero-alloc framed IPC wire codec.
//!
//! Wire layout (little-endian, 24-byte fixed header followed by payload):
//! - `[0..4]`   magic (`b"KEST"`)
//! - `[4..6]`   protocol version (`u16`)
//! - `[6..8]`   frame kind (`u16`)
//! - `[8..12]`  flags (`u32`)
//! - `[12..16]` sequence id (`u32`)
//! - `[16..20]` payload length (`u32`, `<= MAX_PAYLOAD_LEN`)
//! - `[20..24]` CRC-32 (IEEE) over header `[0..20]` and payload `[0..payload_len]`

use crate::error::{Error, Result};

/// 4-byte framing magic prefix.
pub const FRAME_MAGIC: [u8; 4] = *b"KEST";

/// Wire protocol version.
pub const PROTO_VERSION: u16 = 1;

/// Fixed frame header length in bytes.
pub const FRAME_HEADER_LEN: usize = 24;

/// Maximum payload length per IPC frame (64 KiB).
pub const MAX_PAYLOAD_LEN: usize = 64 * 1024;

/// Kind of an IPC frame.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameKind {
    Request = 1,
    Response = 2,
    Event = 3,
    Error = 4,
    Ping = 5,
    Pong = 6,
}

impl FrameKind {
    /// Convert to stable `u16` wire representation.
    #[inline]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Decode a `u16` wire value into a [`FrameKind`].
    #[inline]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Request),
            2 => Some(Self::Response),
            3 => Some(Self::Event),
            4 => Some(Self::Error),
            5 => Some(Self::Ping),
            6 => Some(Self::Pong),
            _ => None,
        }
    }
}

/// Decoded header of a validated Kest IPC frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    pub version: u16,
    pub kind: FrameKind,
    pub flags: u32,
    pub seq: u32,
    pub payload_len: u32,
    pub checksum: u32,
}

/// Precomputed IEEE 802.3 CRC-32 lookup table (polynomial `0xEDB88320`).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if (c & 1) != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Compute deterministic IEEE CRC-32 over a byte slice.
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0, data)
}

/// Update an existing IEEE CRC-32 digest with additional bytes.
pub fn crc32_update(initial: u32, data: &[u8]) -> u32 {
    let mut crc = !initial;
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Compute the frame checksum over the 20-byte header prefix and payload bytes.
pub fn frame_checksum(header_prefix: &[u8; 20], payload: &[u8]) -> u32 {
    let h = crc32_update(0, header_prefix);
    crc32_update(h, payload)
}

/// Encode a Kest IPC frame into `out`, returning the total encoded byte count.
pub fn encode_frame(
    kind: FrameKind,
    flags: u32,
    seq: u32,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(Error::InvalidInput);
    }
    let total_len = FRAME_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Error::InvalidInput)?;
    if out.len() < total_len {
        return Err(Error::InvalidInput);
    }

    let payload_len = u32::try_from(payload.len()).map_err(|_| Error::InvalidInput)?;

    let mut prefix = [0u8; 20];
    prefix[0..4].copy_from_slice(&FRAME_MAGIC);
    prefix[4..6].copy_from_slice(&PROTO_VERSION.to_le_bytes());
    prefix[6..8].copy_from_slice(&kind.to_u16().to_le_bytes());
    prefix[8..12].copy_from_slice(&flags.to_le_bytes());
    prefix[12..16].copy_from_slice(&seq.to_le_bytes());
    prefix[16..20].copy_from_slice(&payload_len.to_le_bytes());

    let checksum = frame_checksum(&prefix, payload);

    out[0..20].copy_from_slice(&prefix);
    out[20..24].copy_from_slice(&checksum.to_le_bytes());
    out[FRAME_HEADER_LEN..total_len].copy_from_slice(payload);

    Ok(total_len)
}

/// Decode and validate a Kest IPC frame from `buf`.
///
/// Returns `(header, payload_slice, total_bytes_consumed)`.
pub fn decode_frame(buf: &[u8]) -> Result<(FrameHeader, &[u8], usize)> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(Error::CorruptFrame);
    }
    if buf[0..4] != FRAME_MAGIC {
        return Err(Error::CorruptFrame);
    }

    let version = u16::from_le_bytes([buf[4], buf[5]]);
    if version != PROTO_VERSION {
        return Err(Error::CorruptFrame);
    }

    let kind_raw = u16::from_le_bytes([buf[6], buf[7]]);
    let kind = FrameKind::from_u16(kind_raw).ok_or(Error::CorruptFrame)?;
    let flags = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let seq = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let payload_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let checksum = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);

    let payload_len_usize = usize::try_from(payload_len).map_err(|_| Error::CorruptFrame)?;
    if payload_len_usize > MAX_PAYLOAD_LEN {
        return Err(Error::CorruptFrame);
    }

    let total_len = FRAME_HEADER_LEN
        .checked_add(payload_len_usize)
        .ok_or(Error::CorruptFrame)?;
    if buf.len() < total_len {
        return Err(Error::CorruptFrame);
    }

    let mut prefix = [0u8; 20];
    prefix.copy_from_slice(&buf[0..20]);
    let payload = &buf[FRAME_HEADER_LEN..total_len];

    if frame_checksum(&prefix, payload) != checksum {
        return Err(Error::CorruptFrame);
    }

    let header = FrameHeader {
        version,
        kind,
        flags,
        seq,
        payload_len,
        checksum,
    };
    Ok((header, payload, total_len))
}

/// Decode a single Kest IPC frame from `buf`, rejecting any trailing bytes.
pub fn decode_frame_exact(buf: &[u8]) -> Result<(FrameHeader, &[u8])> {
    let (header, payload, consumed) = decode_frame(buf)?;
    if consumed != buf.len() {
        return Err(Error::CorruptFrame);
    }
    Ok((header, payload))
}

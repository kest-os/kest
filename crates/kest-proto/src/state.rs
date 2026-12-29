//! Core `#![no_std]` state, service, and capability schema with deterministic binary codecs.

use crate::error::{Error, Result};

/// Maximum length in bytes of a [`StateKey`].
pub const MAX_KEY_LEN: usize = 128;

/// Maximum length in bytes of a [`StateValue::Text`] value.
pub const MAX_STR_VALUE_LEN: usize = 512;

/// Maximum length in bytes of a [`StateValue::Bytes`] value.
pub const MAX_BYTES_VALUE_LEN: usize = 1024;

/// Maximum length in bytes of a [`CapabilityGrant`] scope string.
pub const MAX_SCOPE_LEN: usize = 256;

/// Monotonic transactional revision number for `kest-state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Revision(pub u64);

impl Revision {
    /// Return the next revision, or `None` on overflow.
    #[inline]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Encoded wire length in bytes.
    #[inline]
    pub const fn encoded_len(self) -> usize {
        8
    }

    /// Encode as 8 little-endian bytes.
    pub fn encode(self, out: &mut [u8]) -> Result<usize> {
        if out.len() < 8 {
            return Err(Error::InvalidInput);
        }
        out[0..8].copy_from_slice(&self.0.to_le_bytes());
        Ok(8)
    }

    /// Decode from 8 little-endian bytes.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.len() < 8 {
            return Err(Error::CorruptFrame);
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buf[0..8]);
        Ok((Self(u64::from_le_bytes(bytes)), 8))
    }
}

/// Validated hierarchical key for system and user state (e.g. `display.scale`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateKey<'a>(&'a str);

impl<'a> StateKey<'a> {
    /// Validate and construct a [`StateKey`].
    ///
    /// Keys must be non-empty, `<= MAX_KEY_LEN` bytes, consist of ASCII lowercase letters,
    /// digits, `.`, `-`, or `_`, must not start or end with `.`, and must not contain `..`.
    pub fn new(raw: &'a str) -> Result<Self> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_KEY_LEN {
            return Err(Error::InvalidInput);
        }
        if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
            return Err(Error::InvalidInput);
        }
        let mut prev_dot = false;
        for &b in bytes {
            let valid =
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_';
            if !valid || (b == b'.' && prev_dot) {
                return Err(Error::InvalidInput);
            }
            prev_dot = b == b'.';
        }
        Ok(Self(raw))
    }

    /// Underlying string slice.
    #[inline]
    pub const fn as_str(&self) -> &'a str {
        self.0
    }

    /// Encoded wire length in bytes.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        2 + self.0.len()
    }

    /// Encode as `u16` length (LE) + UTF-8 bytes.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        encode_bytes_u16(self.0.as_bytes(), MAX_KEY_LEN, out)
    }

    /// Decode and re-validate a [`StateKey`].
    pub fn decode(buf: &'a [u8]) -> Result<(Self, usize)> {
        let (raw, used) = decode_bytes_u16(buf, MAX_KEY_LEN)?;
        let s = core::str::from_utf8(raw).map_err(|_| Error::CorruptFrame)?;
        let key = Self::new(s).map_err(|_| Error::CorruptFrame)?;
        Ok((key, used))
    }
}

/// Typed value stored in `kest-state` and carried over IPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StateValue<'a> {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Text(&'a str),
    Bytes(&'a [u8]),
}

impl<'a> StateValue<'a> {
    /// Compute validated encoded length before writing any output bytes.
    pub fn encoded_len(&self) -> Result<usize> {
        match *self {
            Self::Bool(_) => Ok(2),
            Self::Int(_) | Self::Uint(_) => Ok(9),
            Self::Text(s) => {
                if s.len() > MAX_STR_VALUE_LEN {
                    return Err(Error::InvalidInput);
                }
                3usize.checked_add(s.len()).ok_or(Error::InvalidInput)
            }
            Self::Bytes(b) => {
                if b.len() > MAX_BYTES_VALUE_LEN {
                    return Err(Error::InvalidInput);
                }
                3usize.checked_add(b.len()).ok_or(Error::InvalidInput)
            }
        }
    }

    /// Encode with a 1-byte type tag followed by deterministic little-endian payload.
    ///
    /// Checks required buffer capacity upfront so failed encodes write zero bytes to `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let needed = self.encoded_len()?;
        if out.len() < needed {
            return Err(Error::InvalidInput);
        }
        match *self {
            Self::Bool(v) => {
                out[0] = 1;
                out[1] = u8::from(v);
                Ok(2)
            }
            Self::Int(v) => {
                out[0] = 2;
                out[1..9].copy_from_slice(&v.to_le_bytes());
                Ok(9)
            }
            Self::Uint(v) => {
                out[0] = 3;
                out[1..9].copy_from_slice(&v.to_le_bytes());
                Ok(9)
            }
            Self::Text(s) => {
                out[0] = 4;
                let n = encode_bytes_u16(s.as_bytes(), MAX_STR_VALUE_LEN, &mut out[1..])?;
                Ok(1 + n)
            }
            Self::Bytes(b) => {
                out[0] = 5;
                let n = encode_bytes_u16(b, MAX_BYTES_VALUE_LEN, &mut out[1..])?;
                Ok(1 + n)
            }
        }
    }

    /// Decode a tagged [`StateValue`] from `buf`.
    pub fn decode(buf: &'a [u8]) -> Result<(Self, usize)> {
        if buf.is_empty() {
            return Err(Error::CorruptFrame);
        }
        match buf[0] {
            1 => {
                if buf.len() < 2 {
                    return Err(Error::CorruptFrame);
                }
                let val = match buf[1] {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::CorruptFrame),
                };
                Ok((Self::Bool(val), 2))
            }
            2 => {
                if buf.len() < 9 {
                    return Err(Error::CorruptFrame);
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&buf[1..9]);
                Ok((Self::Int(i64::from_le_bytes(raw)), 9))
            }
            3 => {
                if buf.len() < 9 {
                    return Err(Error::CorruptFrame);
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&buf[1..9]);
                Ok((Self::Uint(u64::from_le_bytes(raw)), 9))
            }
            4 => {
                let (raw, n) = decode_bytes_u16(&buf[1..], MAX_STR_VALUE_LEN)?;
                let s = core::str::from_utf8(raw).map_err(|_| Error::CorruptFrame)?;
                Ok((Self::Text(s), 1 + n))
            }
            5 => {
                let (raw, n) = decode_bytes_u16(&buf[1..], MAX_BYTES_VALUE_LEN)?;
                Ok((Self::Bytes(raw), 1 + n))
            }
            _ => Err(Error::CorruptFrame),
        }
    }

    /// Decode a [`StateValue`], rejecting any trailing bytes.
    pub fn decode_exact(buf: &'a [u8]) -> Result<Self> {
        let (val, used) = Self::decode(buf)?;
        if used != buf.len() {
            return Err(Error::CorruptFrame);
        }
        Ok(val)
    }
}

/// Complete revisioned state entry (`key`, `revision`, `value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StateEntry<'a> {
    pub key: StateKey<'a>,
    pub revision: Revision,
    pub value: StateValue<'a>,
}

impl<'a> StateEntry<'a> {
    /// Compute total encoded byte length before mutating `out`.
    pub fn encoded_len(&self) -> Result<usize> {
        let k = self.key.encoded_len();
        let r = self.revision.encoded_len();
        let v = self.value.encoded_len()?;
        k.checked_add(r)
            .and_then(|s| s.checked_add(v))
            .ok_or(Error::InvalidInput)
    }

    /// Encode `key`, `revision`, and `value` sequentially without partial writes on error.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let needed = self.encoded_len()?;
        if out.len() < needed {
            return Err(Error::InvalidInput);
        }
        let n1 = self.key.encode(out)?;
        let n2 = self.revision.encode(&mut out[n1..])?;
        let n3 = self.value.encode(&mut out[n1 + n2..])?;
        Ok(n1 + n2 + n3)
    }

    /// Decode a [`StateEntry`] from `buf`.
    pub fn decode(buf: &'a [u8]) -> Result<(Self, usize)> {
        let (key, n1) = StateKey::decode(buf)?;
        let (revision, n2) = Revision::decode(&buf[n1..])?;
        let (value, n3) = StateValue::decode(&buf[n1 + n2..])?;
        Ok((
            Self {
                key,
                revision,
                value,
            },
            n1 + n2 + n3,
        ))
    }

    /// Decode a [`StateEntry`], rejecting any trailing bytes.
    pub fn decode_exact(buf: &'a [u8]) -> Result<Self> {
        let (entry, used) = Self::decode(buf)?;
        if used != buf.len() {
            return Err(Error::CorruptFrame);
        }
        Ok(entry)
    }
}

/// Unique supervisor identifier for a system service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceId(pub u32);

impl ServiceId {
    /// Encode as 4 little-endian bytes.
    pub fn encode(self, out: &mut [u8]) -> Result<usize> {
        if out.len() < 4 {
            return Err(Error::InvalidInput);
        }
        out[0..4].copy_from_slice(&self.0.to_le_bytes());
        Ok(4)
    }

    /// Decode from 4 little-endian bytes.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.len() < 4 {
            return Err(Error::CorruptFrame);
        }
        let mut raw = [0u8; 4];
        raw.copy_from_slice(&buf[0..4]);
        Ok((Self(u32::from_le_bytes(raw)), 4))
    }
}

/// Lifecycle state of a supervised service in `kest-init`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceState {
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Stopping = 3,
    Failed = 4,
}

impl ServiceState {
    /// Convert to stable `u8` wire code.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decode from `u8` wire code.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Stopped),
            1 => Some(Self::Starting),
            2 => Some(Self::Running),
            3 => Some(Self::Stopping),
            4 => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Kind of capability enforced by `kest-cap` and `kest-pal::Sandbox`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapabilityKind {
    ReadPath = 1,
    WritePath = 2,
    NetClient = 3,
    NetBind = 4,
    Display = 5,
    Input = 6,
    Audio = 7,
    Power = 8,
    IpcConnect = 9,
    ProcessSpawn = 10,
}

impl CapabilityKind {
    /// Convert to stable `u8` wire code.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decode from `u8` wire code.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::ReadPath),
            2 => Some(Self::WritePath),
            3 => Some(Self::NetClient),
            4 => Some(Self::NetBind),
            5 => Some(Self::Display),
            6 => Some(Self::Input),
            7 => Some(Self::Audio),
            8 => Some(Self::Power),
            9 => Some(Self::IpcConnect),
            10 => Some(Self::ProcessSpawn),
            _ => None,
        }
    }
}

/// A single scoped capability grant passed over IPC or applied to a sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapabilityGrant<'a> {
    pub kind: CapabilityKind,
    pub scope: &'a str,
    pub read_only: bool,
}

impl<'a> CapabilityGrant<'a> {
    /// Validate and construct a [`CapabilityGrant`].
    pub fn new(kind: CapabilityKind, scope: &'a str, read_only: bool) -> Result<Self> {
        if scope.is_empty() || scope.len() > MAX_SCOPE_LEN || scope.as_bytes().contains(&0) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            kind,
            scope,
            read_only,
        })
    }

    /// Encode as `kind(u8) + read_only(u8) + scope(u16 len + UTF-8)` with zero partial writes on error.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        if self.scope.is_empty()
            || self.scope.len() > MAX_SCOPE_LEN
            || self.scope.as_bytes().contains(&0)
        {
            return Err(Error::InvalidInput);
        }
        let needed = 4usize
            .checked_add(self.scope.len())
            .ok_or(Error::InvalidInput)?;
        if out.len() < needed {
            return Err(Error::InvalidInput);
        }
        out[0] = self.kind.to_u8();
        out[1] = u8::from(self.read_only);
        let n = encode_bytes_u16(self.scope.as_bytes(), MAX_SCOPE_LEN, &mut out[2..])?;
        Ok(2 + n)
    }

    /// Decode and validate a [`CapabilityGrant`].
    pub fn decode(buf: &'a [u8]) -> Result<(Self, usize)> {
        if buf.len() < 2 {
            return Err(Error::CorruptFrame);
        }
        let kind = CapabilityKind::from_u8(buf[0]).ok_or(Error::CorruptFrame)?;
        let read_only = match buf[1] {
            0 => false,
            1 => true,
            _ => return Err(Error::CorruptFrame),
        };
        let (raw, n) = decode_bytes_u16(&buf[2..], MAX_SCOPE_LEN)?;
        let scope = core::str::from_utf8(raw).map_err(|_| Error::CorruptFrame)?;
        let grant = Self::new(kind, scope, read_only).map_err(|_| Error::CorruptFrame)?;
        Ok((grant, 2 + n))
    }

    /// Decode a [`CapabilityGrant`], rejecting any trailing bytes.
    pub fn decode_exact(buf: &'a [u8]) -> Result<Self> {
        let (grant, used) = Self::decode(buf)?;
        if used != buf.len() {
            return Err(Error::CorruptFrame);
        }
        Ok(grant)
    }
}

fn encode_bytes_u16(data: &[u8], max_len: usize, out: &mut [u8]) -> Result<usize> {
    if data.len() > max_len {
        return Err(Error::InvalidInput);
    }
    let len_u16 = u16::try_from(data.len()).map_err(|_| Error::InvalidInput)?;
    let total = 2usize.checked_add(data.len()).ok_or(Error::InvalidInput)?;
    if out.len() < total {
        return Err(Error::InvalidInput);
    }
    out[0..2].copy_from_slice(&len_u16.to_le_bytes());
    out[2..total].copy_from_slice(data);
    Ok(total)
}

fn decode_bytes_u16(buf: &[u8], max_len: usize) -> Result<(&[u8], usize)> {
    if buf.len() < 2 {
        return Err(Error::CorruptFrame);
    }
    let len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
    if len > max_len {
        return Err(Error::CorruptFrame);
    }
    let total = 2usize.checked_add(len).ok_or(Error::CorruptFrame)?;
    if buf.len() < total {
        return Err(Error::CorruptFrame);
    }
    Ok((&buf[2..total], total))
}

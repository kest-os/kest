//! Deterministic versioned binary snapshot codec with IEEE CRC-32 integrity verification.
//!
//! Snapshot wire format (all multi-byte integers little-endian):
//! - `[0..4]`   magic (`b"KST1"`)
//! - `[4..6]`   version (`u16`, currently `1`)
//! - `[6..8]`   flags (`u16`, currently `0`)
//! - `[8..16]`  revision (`u64`; `Revision(0)` is reserved strictly for empty snapshots)
//! - `[16..24]` updated_wall_ns (`u64`)
//! - `[24..28]` entry_count (`u32`)
//! - `[28..N-4]` `entry_count` strictly sorted `(StateKey, StateValue)` pairs
//! - `[N-4..N]` IEEE CRC-32 (`kest_proto::crc32`) over bytes `[0..N-4]`

use std::collections::BTreeMap;

use kest_proto::{Error, Result, Revision, StateKey, StateValue, crc32};

use crate::types::{OwnedStateKey, OwnedStateValue};

/// 4-byte binary snapshot magic header.
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"KST1";

/// Current snapshot format version.
pub const SNAPSHOT_VERSION: u16 = 1;

/// Default snapshot flags (reserved; non-zero flags are rejected).
pub const SNAPSHOT_FLAGS: u16 = 0;

/// Fixed snapshot header size in bytes.
pub const SNAPSHOT_HEADER_LEN: usize = 28;

/// Fixed trailing CRC-32 checksum size in bytes.
pub const SNAPSHOT_TRAILER_LEN: usize = 4;

/// Hard upper bound on entries in a single state snapshot.
pub const MAX_SNAPSHOT_ENTRIES: usize = 65_536;

/// Hard upper bound on total encoded snapshot byte size (16 MiB).
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// Minimum encoded byte size of a valid `(StateKey, StateValue)` entry:
/// 2-byte key len + 1-byte key + 1-byte value tag + 1-byte bool payload.
const MIN_ENTRY_ENCODED_LEN: usize = 5;

/// Validated snapshot decoded from persistent storage bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedSnapshot {
    pub revision: Revision,
    pub updated_wall_ns: u64,
    pub entries: BTreeMap<OwnedStateKey, OwnedStateValue>,
}

/// Encode a `BTreeMap` of state entries into deterministic versioned snapshot bytes.
///
/// Rejects populated `Revision(0)` snapshots (`Revision(0)` is strictly reserved for empty state).
pub fn encode_snapshot(
    revision: Revision,
    updated_wall_ns: u64,
    entries: &BTreeMap<OwnedStateKey, OwnedStateValue>,
) -> Result<Vec<u8>> {
    let pairs: Vec<(&OwnedStateKey, &OwnedStateValue)> = entries.iter().collect();
    encode_snapshot_sorted(revision, updated_wall_ns, &pairs)
}

/// Encode a pre-sorted slice of unique `(OwnedStateKey, OwnedStateValue)` pairs.
///
/// Enforces strict ascending key ordering, empty-only `Revision(0)`, `kest-proto` key/value
/// bounds, overflow-checked total sizing, and appends a trailing IEEE CRC-32.
pub(crate) fn encode_snapshot_sorted(
    revision: Revision,
    updated_wall_ns: u64,
    entries: &[(&OwnedStateKey, &OwnedStateValue)],
) -> Result<Vec<u8>> {
    if revision == Revision(0) && !entries.is_empty() {
        return Err(Error::InvalidInput);
    }
    if entries.len() > MAX_SNAPSHOT_ENTRIES {
        return Err(Error::InvalidInput);
    }
    let entry_count = u32::try_from(entries.len()).map_err(|_| Error::InvalidInput)?;

    let mut total_len = SNAPSHOT_HEADER_LEN;
    let mut prev_key: Option<&str> = None;

    for &(key, value) in entries {
        let wire_key = key.as_wire()?;
        if let Some(prev) = prev_key
            && wire_key.as_str() <= prev
        {
            return Err(Error::InvalidInput);
        }
        prev_key = Some(wire_key.as_str());

        let key_len = wire_key.encoded_len();
        let val_len = value.as_wire().encoded_len()?;
        total_len = total_len
            .checked_add(key_len)
            .and_then(|n| n.checked_add(val_len))
            .ok_or(Error::InvalidInput)?;
    }

    total_len = total_len
        .checked_add(SNAPSHOT_TRAILER_LEN)
        .ok_or(Error::InvalidInput)?;
    if total_len > MAX_SNAPSHOT_BYTES {
        return Err(Error::InvalidInput);
    }

    let mut out = vec![0u8; total_len];
    out[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
    out[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&SNAPSHOT_FLAGS.to_le_bytes());
    out[8..16].copy_from_slice(&revision.0.to_le_bytes());
    out[16..24].copy_from_slice(&updated_wall_ns.to_le_bytes());
    out[24..28].copy_from_slice(&entry_count.to_le_bytes());

    let mut offset = SNAPSHOT_HEADER_LEN;
    for &(key, value) in entries {
        let wire_key = key.as_wire()?;
        let n_key = wire_key.encode(&mut out[offset..])?;
        offset = offset.checked_add(n_key).ok_or(Error::Internal)?;

        let n_val = value.as_wire().encode(&mut out[offset..])?;
        offset = offset.checked_add(n_val).ok_or(Error::Internal)?;
    }

    let checksum_offset = total_len
        .checked_sub(SNAPSHOT_TRAILER_LEN)
        .ok_or(Error::Internal)?;
    if offset != checksum_offset {
        return Err(Error::Internal);
    }

    let checksum = crc32(&out[..checksum_offset]);
    out[checksum_offset..total_len].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// Strictly decode and verify a binary state snapshot.
///
/// Rejects bad magic, unsupported version, non-zero flags, populated `Revision(0)`, CRC mismatch,
/// unsorted or duplicate keys, invalid keys/values, length overflows, truncated buffers, and
/// trailing bytes with [`Error::CorruptFrame`].
pub fn decode_snapshot(buf: &[u8]) -> Result<DecodedSnapshot> {
    let min_len = SNAPSHOT_HEADER_LEN
        .checked_add(SNAPSHOT_TRAILER_LEN)
        .ok_or(Error::CorruptFrame)?;
    if buf.len() < min_len || buf.len() > MAX_SNAPSHOT_BYTES {
        return Err(Error::CorruptFrame);
    }

    let checksum_offset = buf
        .len()
        .checked_sub(SNAPSHOT_TRAILER_LEN)
        .ok_or(Error::CorruptFrame)?;
    let stored_crc = u32::from_le_bytes([
        buf[checksum_offset],
        buf[checksum_offset + 1],
        buf[checksum_offset + 2],
        buf[checksum_offset + 3],
    ]);
    if crc32(&buf[..checksum_offset]) != stored_crc {
        return Err(Error::CorruptFrame);
    }

    if buf[0..4] != SNAPSHOT_MAGIC {
        return Err(Error::CorruptFrame);
    }
    let version = u16::from_le_bytes([buf[4], buf[5]]);
    if version != SNAPSHOT_VERSION {
        return Err(Error::CorruptFrame);
    }
    let flags = u16::from_le_bytes([buf[6], buf[7]]);
    if flags != SNAPSHOT_FLAGS {
        return Err(Error::CorruptFrame);
    }

    let revision = Revision(u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]));
    let updated_wall_ns = u64::from_le_bytes([
        buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
    ]);
    let entry_count = usize::try_from(u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]))
        .map_err(|_| Error::CorruptFrame)?;

    if entry_count > MAX_SNAPSHOT_ENTRIES {
        return Err(Error::CorruptFrame);
    }
    if revision == Revision(0) && entry_count > 0 {
        return Err(Error::CorruptFrame);
    }

    let body = &buf[SNAPSHOT_HEADER_LEN..checksum_offset];
    let min_body_bytes = entry_count
        .checked_mul(MIN_ENTRY_ENCODED_LEN)
        .ok_or(Error::CorruptFrame)?;
    if body.len() < min_body_bytes {
        return Err(Error::CorruptFrame);
    }

    let mut entries = BTreeMap::new();
    let mut offset = 0usize;
    let mut prev_key: Option<&str> = None;

    for _ in 0..entry_count {
        let (key, n_key) = StateKey::decode(&body[offset..])?;
        if let Some(prev) = prev_key
            && key.as_str() <= prev
        {
            return Err(Error::CorruptFrame);
        }
        prev_key = Some(key.as_str());
        offset = offset.checked_add(n_key).ok_or(Error::CorruptFrame)?;

        let (val, n_val) = StateValue::decode(&body[offset..])?;
        offset = offset.checked_add(n_val).ok_or(Error::CorruptFrame)?;

        let owned_val = OwnedStateValue::from_wire(val).map_err(|_| Error::CorruptFrame)?;
        entries.insert(OwnedStateKey::from(key), owned_val);
    }

    if offset != body.len() {
        return Err(Error::CorruptFrame);
    }

    Ok(DecodedSnapshot {
        revision,
        updated_wall_ns,
        entries,
    })
}

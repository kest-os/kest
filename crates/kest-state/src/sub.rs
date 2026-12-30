//! Live prefix-filtered state change subscriptions over framed `kest-proto` IPC.
//!
//! Each delta batch is encoded as a versioned binary payload (`MAGIC = b"KSB1"`) and wrapped in
//! a `kest-proto` [`FrameKind::Event`] frame with flags [`STATE_UPDATE_EVENT_FLAGS`].
//!
//! ## Wire Layout (`KSB1` payload, little-endian, 24-byte header)
//! - `[0..4]`   magic (`b"KSB1"`)
//! - `[4..6]`   version (`u16`, currently `1`)
//! - `[6..8]`   flags (`u16`, currently `0`)
//! - `[8..16]`  revision (`u64`)
//! - `[16..18]` `chunk_index` (`u16`, 0-based, `< chunk_total`)
//! - `[18..20]` `chunk_total` (`u16`, `>= 1`)
//! - `[20..24]` `change_count` (`u32`)
//! - `[24..]`   strictly sorted `(StateKey, op, [StateValue])` deltas
//!
//! ## Subscriber Resync Semantics
//! Each subscription maintains an independent monotonic `seq: u32` (starting at `1` and advancing
//! on every frame attempted for that subscriber, including frames dropped due to `WouldBlock` or
//! transient `Io` errors). Large revisions exceeding `MAX_PAYLOAD_LEN` are split into sequential
//! chunks sharing `revision` and `chunk_total`. Subscribers MUST track expected `seq` and
//! `chunk_index`: upon observing any `seq` gap, an incomplete chunk sequence before a newer
//! revision arrives, or a channel reconnect, the subscriber MUST resync full state via
//! [`crate::StateStore::snapshot`].

use std::collections::BTreeMap;

use kest_pal::{ChannelId, Ipc};
use kest_proto::{
    Error, FRAME_HEADER_LEN, FrameHeader, FrameKind, MAX_PAYLOAD_LEN, Result, Revision, StateKey,
    StateValue, decode_frame_exact, encode_frame,
};

use crate::types::{OwnedStateKey, OwnedStateValue, StateChange, validate_prefix};

/// 4-byte binary magic prefix for [`StateChangeBatch`] payloads.
pub const BATCH_MAGIC: [u8; 4] = *b"KSB1";

/// Current [`StateChangeBatch`] payload format version.
pub const BATCH_VERSION: u16 = 1;

/// Fixed [`StateChangeBatch`] payload header size in bytes.
pub const BATCH_HEADER_LEN: usize = 24;

/// `kest-proto` [`FrameHeader::flags`] value marking a `kest-state` change-batch event frame.
pub const STATE_UPDATE_EVENT_FLAGS: u32 = 0x0001;

const BATCH_FLAGS: u16 = 0;
const OP_DELETE: u8 = 0;
const OP_SET: u8 = 1;
const MIN_CHANGE_LEN: usize = 4; // 2-byte key len + 1-byte key + 1-byte op

/// Unique handle identifying a registered live subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubscriptionId(pub u64);

/// Batch (or one chunk of a multi-chunk batch) of sorted key deltas for a committed revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateChangeBatch {
    pub revision: Revision,
    pub chunk_index: u16,
    pub chunk_total: u16,
    pub changes: Vec<StateChange>,
}

/// Delivery outcome summary returned by [`crate::StateStore::commit_and_notify`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotifyReport {
    /// Number of matching subscribers that received all chunks of the delta update.
    pub delivered: usize,
    /// Number of matching subscribers whose channel returned [`Error::WouldBlock`].
    pub would_block: usize,
    /// Number of matching subscribers pruned due to [`Error::BrokenPipe`] or [`Error::NotFound`].
    pub disconnected: usize,
    /// Number of matching subscribers whose send hit a transient transport error (e.g. `Error::Io`).
    pub failed: usize,
}

#[derive(Clone, Debug)]
struct Subscription {
    prefix: String,
    channel: ChannelId,
    next_seq: u32,
}

/// Prefix-filtered live subscription registry delivering framed updates over [`kest_pal::Ipc`].
#[derive(Debug)]
pub struct SubscriptionHub {
    next_id: u64,
    subs: BTreeMap<SubscriptionId, Subscription>,
}

impl Default for SubscriptionHub {
    fn default() -> Self {
        Self::new()
    }
}

impl SubscriptionHub {
    /// Construct an empty [`SubscriptionHub`].
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            subs: BTreeMap::new(),
        }
    }

    /// Number of active registered subscriptions.
    #[inline]
    pub fn len(&self) -> usize {
        self.subs.len()
    }

    /// Returns `true` if no subscriptions are registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.subs.is_empty()
    }

    /// Subscribe `channel` to committed deltas whose keys match `prefix` (`""` matches all keys).
    ///
    /// At most one active subscription per [`ChannelId`] is allowed so every channel carries one
    /// unambiguous monotonic sequence stream; duplicate channels return [`Error::AlreadyExists`].
    pub fn subscribe(&mut self, prefix: &str, channel: ChannelId) -> Result<SubscriptionId> {
        validate_prefix(prefix)?;
        if self.subs.values().any(|s| s.channel == channel) {
            return Err(Error::AlreadyExists);
        }
        let id = SubscriptionId(self.next_id);
        self.next_id = self.next_id.checked_add(1).ok_or(Error::Internal)?;
        self.subs.insert(
            id,
            Subscription {
                prefix: prefix.to_owned(),
                channel,
                next_seq: 1,
            },
        );
        Ok(id)
    }

    /// Remove a registered subscription by `id`.
    pub fn unsubscribe(&mut self, id: SubscriptionId) -> Result<()> {
        self.subs.remove(&id).map(|_| ()).ok_or(Error::NotFound)
    }

    /// Clear all registered subscriptions.
    pub fn clear(&mut self) {
        self.subs.clear();
    }

    /// Advance every active subscription's `next_seq` by 1 so the next delivered frame exhibits a
    /// sequence gap signaling receivers to resync via [`crate::StateStore::snapshot`].
    pub(crate) fn invalidate_all_sequences(&mut self) {
        for sub in self.subs.values_mut() {
            sub.next_seq = sub.next_seq.wrapping_add(1);
        }
    }

    /// Deliver matching deltas for `revision` to all registered subscribers.
    ///
    /// Subscribers whose channels return [`Error::BrokenPipe`] or [`Error::NotFound`] are
    /// automatically pruned; slow or errored subscribers never abort delivery to other peers.
    pub(crate) fn notify<P: Ipc>(
        &mut self,
        pal: &mut P,
        revision: Revision,
        changes: &[StateChange],
    ) -> NotifyReport {
        let mut report = NotifyReport::default();
        if changes.is_empty() || self.subs.is_empty() {
            return report;
        }

        let mut to_prune = Vec::new();

        for (&id, sub) in &mut self.subs {
            let matching: Vec<&StateChange> = changes
                .iter()
                .filter(|c| c.key.as_str().starts_with(&sub.prefix))
                .collect();
            if matching.is_empty() {
                continue;
            }

            let chunks = match chunk_changes_for_ipc(&matching) {
                Ok(c) => c,
                Err(_) => {
                    sub.next_seq = sub.next_seq.wrapping_add(1);
                    report.failed += 1;
                    continue;
                }
            };
            let Ok(chunk_total) = u16::try_from(chunks.len()) else {
                sub.next_seq = sub.next_seq.wrapping_add(1);
                report.failed += 1;
                continue;
            };

            let mut subscriber_done = true;
            for (idx, chunk) in chunks.iter().enumerate() {
                let Ok(chunk_index) = u16::try_from(idx) else {
                    sub.next_seq = sub.next_seq.wrapping_add(1);
                    report.failed += 1;
                    subscriber_done = false;
                    break;
                };
                // Advance per-subscriber seq before attempting send so any dropped frame or
                // aborted multi-chunk revision creates an observable seq gap on the receiver.
                let seq = sub.next_seq;
                sub.next_seq = sub.next_seq.wrapping_add(1);

                let frame = match encode_change_refs_frame(
                    seq,
                    revision,
                    chunk_index,
                    chunk_total,
                    chunk,
                ) {
                    Ok(f) => f,
                    Err(_) => {
                        report.failed += 1;
                        subscriber_done = false;
                        break;
                    }
                };
                match pal.send(sub.channel, &frame) {
                    Ok(()) => {}
                    Err(Error::WouldBlock) => {
                        report.would_block += 1;
                        subscriber_done = false;
                        break;
                    }
                    Err(Error::BrokenPipe | Error::NotFound) => {
                        report.disconnected += 1;
                        to_prune.push(id);
                        subscriber_done = false;
                        break;
                    }
                    Err(_) => {
                        report.failed += 1;
                        subscriber_done = false;
                        break;
                    }
                }
            }
            if subscriber_done {
                report.delivered += 1;
            }
        }

        for id in to_prune {
            self.subs.remove(&id);
        }
        report
    }
}

/// Encode a [`StateChangeBatch`] into deterministic binary payload bytes.
pub fn encode_change_batch(batch: &StateChangeBatch) -> Result<Vec<u8>> {
    let refs: Vec<&StateChange> = batch.changes.iter().collect();
    encode_change_refs(batch.revision, batch.chunk_index, batch.chunk_total, &refs)
}

/// Strictly decode a [`StateChangeBatch`] payload, rejecting trailing bytes or corrupt fields.
pub fn decode_change_batch(buf: &[u8]) -> Result<StateChangeBatch> {
    if buf.len() < BATCH_HEADER_LEN || buf.len() > MAX_PAYLOAD_LEN {
        return Err(Error::CorruptFrame);
    }
    if buf[0..4] != BATCH_MAGIC {
        return Err(Error::CorruptFrame);
    }
    let version = u16::from_le_bytes([buf[4], buf[5]]);
    if version != BATCH_VERSION {
        return Err(Error::CorruptFrame);
    }
    let flags = u16::from_le_bytes([buf[6], buf[7]]);
    if flags != BATCH_FLAGS {
        return Err(Error::CorruptFrame);
    }

    let revision = Revision(u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]));
    let chunk_index = u16::from_le_bytes([buf[16], buf[17]]);
    let chunk_total = u16::from_le_bytes([buf[18], buf[19]]);
    if chunk_total == 0 || chunk_index >= chunk_total {
        return Err(Error::CorruptFrame);
    }

    let count = usize::try_from(u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]))
        .map_err(|_| Error::CorruptFrame)?;

    let body = &buf[BATCH_HEADER_LEN..];
    let min_body = count
        .checked_mul(MIN_CHANGE_LEN)
        .ok_or(Error::CorruptFrame)?;
    if body.len() < min_body {
        return Err(Error::CorruptFrame);
    }

    let mut changes = Vec::with_capacity(count);
    let mut offset = 0usize;
    let mut prev_key: Option<&str> = None;

    for _ in 0..count {
        let (key, n_key) = StateKey::decode(&body[offset..])?;
        if let Some(prev) = prev_key
            && key.as_str() <= prev
        {
            return Err(Error::CorruptFrame);
        }
        prev_key = Some(key.as_str());
        offset = offset.checked_add(n_key).ok_or(Error::CorruptFrame)?;

        if offset >= body.len() {
            return Err(Error::CorruptFrame);
        }
        let op = body[offset];
        offset = offset.checked_add(1).ok_or(Error::CorruptFrame)?;

        let value = match op {
            OP_DELETE => None,
            OP_SET => {
                let (val, n_val) = StateValue::decode(&body[offset..])?;
                offset = offset.checked_add(n_val).ok_or(Error::CorruptFrame)?;
                Some(OwnedStateValue::from_wire(val).map_err(|_| Error::CorruptFrame)?)
            }
            _ => return Err(Error::CorruptFrame),
        };

        changes.push(StateChange {
            key: OwnedStateKey::from(key),
            value,
        });
    }

    if offset != body.len() {
        return Err(Error::CorruptFrame);
    }

    Ok(StateChangeBatch {
        revision,
        chunk_index,
        chunk_total,
        changes,
    })
}

/// Encode a [`StateChangeBatch`] wrapped in a CRC-32 verified `kest-proto` [`FrameKind::Event`]
/// frame with flags [`STATE_UPDATE_EVENT_FLAGS`].
pub fn encode_change_batch_frame(seq: u32, batch: &StateChangeBatch) -> Result<Vec<u8>> {
    let refs: Vec<&StateChange> = batch.changes.iter().collect();
    encode_change_refs_frame(
        seq,
        batch.revision,
        batch.chunk_index,
        batch.chunk_total,
        &refs,
    )
}

/// Decode and strictly verify a framed [`StateChangeBatch`] received over IPC.
pub fn decode_change_batch_frame(buf: &[u8]) -> Result<(FrameHeader, StateChangeBatch)> {
    let (header, payload) = decode_frame_exact(buf)?;
    if header.kind != FrameKind::Event || header.flags != STATE_UPDATE_EVENT_FLAGS {
        return Err(Error::CorruptFrame);
    }
    let batch = decode_change_batch(payload)?;
    Ok((header, batch))
}

fn change_encoded_len(change: &StateChange) -> Result<usize> {
    let key_len = change.key.as_wire()?.encoded_len();
    let val_len = match &change.value {
        Some(v) => v.as_wire().encoded_len()?,
        None => 0,
    };
    key_len
        .checked_add(1)
        .and_then(|n| n.checked_add(val_len))
        .ok_or(Error::InvalidInput)
}

fn chunk_changes_for_ipc<'a>(changes: &'a [&'a StateChange]) -> Result<Vec<&'a [&'a StateChange]>> {
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut cur_bytes = BATCH_HEADER_LEN;

    for (idx, change) in changes.iter().enumerate() {
        let len = change_encoded_len(change)?;
        if BATCH_HEADER_LEN.saturating_add(len) > MAX_PAYLOAD_LEN {
            return Err(Error::InvalidInput);
        }
        let next = cur_bytes.checked_add(len).ok_or(Error::InvalidInput)?;
        if next > MAX_PAYLOAD_LEN {
            chunks.push(&changes[start..idx]);
            start = idx;
            cur_bytes = BATCH_HEADER_LEN + len;
        } else {
            cur_bytes = next;
        }
    }

    if start < changes.len() {
        chunks.push(&changes[start..]);
    }
    Ok(chunks)
}

fn encode_change_refs(
    revision: Revision,
    chunk_index: u16,
    chunk_total: u16,
    changes: &[&StateChange],
) -> Result<Vec<u8>> {
    if chunk_total == 0 || chunk_index >= chunk_total {
        return Err(Error::InvalidInput);
    }
    let count = u32::try_from(changes.len()).map_err(|_| Error::InvalidInput)?;
    let mut total_len = BATCH_HEADER_LEN;
    let mut prev_key: Option<&str> = None;

    for change in changes {
        let wire_key = change.key.as_wire()?;
        if let Some(prev) = prev_key
            && wire_key.as_str() <= prev
        {
            return Err(Error::InvalidInput);
        }
        prev_key = Some(wire_key.as_str());

        let len = change_encoded_len(change)?;
        total_len = total_len.checked_add(len).ok_or(Error::InvalidInput)?;
    }

    if total_len > MAX_PAYLOAD_LEN {
        return Err(Error::InvalidInput);
    }

    let mut out = vec![0u8; total_len];
    out[0..4].copy_from_slice(&BATCH_MAGIC);
    out[4..6].copy_from_slice(&BATCH_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&BATCH_FLAGS.to_le_bytes());
    out[8..16].copy_from_slice(&revision.0.to_le_bytes());
    out[16..18].copy_from_slice(&chunk_index.to_le_bytes());
    out[18..20].copy_from_slice(&chunk_total.to_le_bytes());
    out[20..24].copy_from_slice(&count.to_le_bytes());

    let mut offset = BATCH_HEADER_LEN;
    for change in changes {
        let n_key = change.key.as_wire()?.encode(&mut out[offset..])?;
        offset = offset.checked_add(n_key).ok_or(Error::Internal)?;

        match &change.value {
            None => {
                out[offset] = OP_DELETE;
                offset = offset.checked_add(1).ok_or(Error::Internal)?;
            }
            Some(val) => {
                out[offset] = OP_SET;
                offset = offset.checked_add(1).ok_or(Error::Internal)?;
                let n_val = val.as_wire().encode(&mut out[offset..])?;
                offset = offset.checked_add(n_val).ok_or(Error::Internal)?;
            }
        }
    }

    if offset != total_len {
        return Err(Error::Internal);
    }
    Ok(out)
}

fn encode_change_refs_frame(
    seq: u32,
    revision: Revision,
    chunk_index: u16,
    chunk_total: u16,
    changes: &[&StateChange],
) -> Result<Vec<u8>> {
    let payload = encode_change_refs(revision, chunk_index, chunk_total, changes)?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Error::InvalidInput)?;
    let mut frame = vec![0u8; total_len];
    let written = encode_frame(
        FrameKind::Event,
        STATE_UPDATE_EVENT_FLAGS,
        seq,
        &payload,
        &mut frame,
    )?;
    if written != total_len {
        return Err(Error::Internal);
    }
    Ok(frame)
}

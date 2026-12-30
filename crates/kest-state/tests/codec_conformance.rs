//! Conformance and corruption-rejection tests for `kest-state` binary codecs.

use std::collections::BTreeMap;

use kest_proto::{
    Error, FRAME_HEADER_LEN, FrameKind, MAX_BYTES_VALUE_LEN, MAX_KEY_LEN, MAX_PAYLOAD_LEN,
    MAX_STR_VALUE_LEN, Revision, StateEntry, StateKey, StateValue, crc32, encode_frame,
};
use kest_state::{
    BATCH_HEADER_LEN, BATCH_MAGIC, BATCH_VERSION, MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_ENTRIES,
    OwnedStateKey, OwnedStateValue, SNAPSHOT_HEADER_LEN, SNAPSHOT_MAGIC, SNAPSHOT_TRAILER_LEN,
    SNAPSHOT_VERSION, STATE_UPDATE_EVENT_FLAGS, StateChange, StateChangeBatch, decode_change_batch,
    decode_change_batch_frame, decode_snapshot, encode_change_batch, encode_change_batch_frame,
    encode_snapshot, from_wire_entry, to_wire_entry, validate_prefix,
};

fn write_snapshot_with_valid_crc(mut body_with_header: Vec<u8>) -> Vec<u8> {
    let crc = crc32(&body_with_header);
    body_with_header.extend_from_slice(&crc.to_le_bytes());
    body_with_header
}

fn make_header(version: u16, flags: u16, rev: u64, wall_ns: u64, count: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(SNAPSHOT_HEADER_LEN);
    buf.extend_from_slice(&SNAPSHOT_MAGIC);
    buf.extend_from_slice(&version.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&rev.to_le_bytes());
    buf.extend_from_slice(&wall_ns.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf
}

fn make_batch_header(
    version: u16,
    flags: u16,
    rev: u64,
    chunk_idx: u16,
    chunk_total: u16,
    count: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(BATCH_HEADER_LEN);
    buf.extend_from_slice(&BATCH_MAGIC);
    buf.extend_from_slice(&version.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&rev.to_le_bytes());
    buf.extend_from_slice(&chunk_idx.to_le_bytes());
    buf.extend_from_slice(&chunk_total.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf
}

#[test]
fn snapshot_round_trip_all_value_types_bounds_and_wire_entry_bridge() {
    // Empty snapshot at Revision(0) is valid
    let empty = BTreeMap::new();
    let enc_empty = encode_snapshot(Revision(0), 0, &empty).unwrap();
    assert_eq!(enc_empty.len(), SNAPSHOT_HEADER_LEN + SNAPSHOT_TRAILER_LEN);
    let dec_empty = decode_snapshot(&enc_empty).unwrap();
    assert_eq!(dec_empty.revision, Revision(0));
    assert_eq!(dec_empty.updated_wall_ns, 0);
    assert!(dec_empty.entries.is_empty());

    // All 5 value types + max-length boundaries
    let max_key = "a".repeat(MAX_KEY_LEN);
    let max_str = "x".repeat(MAX_STR_VALUE_LEN);
    let max_bytes = vec![0xABu8; MAX_BYTES_VALUE_LEN];

    let mut map = BTreeMap::new();
    map.insert(
        OwnedStateKey::new("audio.muted").unwrap(),
        OwnedStateValue::Bool(true),
    );
    map.insert(
        OwnedStateKey::new("display.offset").unwrap(),
        OwnedStateValue::Int(-42_000),
    );
    map.insert(
        OwnedStateKey::new("display.scale").unwrap(),
        OwnedStateValue::Uint(200),
    );
    map.insert(
        OwnedStateKey::new("shell.theme").unwrap(),
        OwnedStateValue::text(max_str.clone()).unwrap(),
    );
    map.insert(
        OwnedStateKey::new(max_key.clone()).unwrap(),
        OwnedStateValue::bytes(max_bytes.clone()).unwrap(),
    );

    let enc = encode_snapshot(Revision(42), 1_700_000_000_123, &map).unwrap();
    let dec = decode_snapshot(&enc).unwrap();
    assert_eq!(dec.revision, Revision(42));
    assert_eq!(dec.updated_wall_ns, 1_700_000_000_123);
    assert_eq!(dec.entries, map);

    // Determinism regardless of insertion order
    let mut map_rev = BTreeMap::new();
    for (k, v) in map.iter().rev() {
        map_rev.insert(k.clone(), v.clone());
    }
    let enc_rev = encode_snapshot(Revision(42), 1_700_000_000_123, &map_rev).unwrap();
    assert_eq!(enc, enc_rev);

    // Bridge to/from `#![no_std]` `kest_proto::StateEntry`
    let key = OwnedStateKey::new("display.scale").unwrap();
    let val = OwnedStateValue::Uint(200);
    let wire: StateEntry<'_> = to_wire_entry(&key, Revision(42), &val).unwrap();
    let mut wire_buf = [0u8; 64];
    let n = wire.encode(&mut wire_buf).unwrap();
    let decoded_wire = StateEntry::decode_exact(&wire_buf[..n]).unwrap();
    let (k2, r2, v2) = from_wire_entry(decoded_wire).unwrap();
    assert_eq!(k2, key);
    assert_eq!(r2, Revision(42));
    assert_eq!(v2, val);
}

#[test]
fn snapshot_rejects_truncation_trailing_and_every_bit_flip() {
    let mut map = BTreeMap::new();
    map.insert(
        OwnedStateKey::new("display.scale").unwrap(),
        OwnedStateValue::Uint(150),
    );
    map.insert(
        OwnedStateKey::new("net.wifi.enabled").unwrap(),
        OwnedStateValue::Bool(false),
    );
    map.insert(
        OwnedStateKey::new("sys.hostname").unwrap(),
        OwnedStateValue::Text(String::from("kest-host")),
    );

    let encoded = encode_snapshot(Revision(7), 9_999, &map).unwrap();

    // Every strict prefix must fail with CorruptFrame
    for cut in 0..encoded.len() {
        assert_eq!(
            decode_snapshot(&encoded[..cut]).unwrap_err(),
            Error::CorruptFrame,
            "prefix len {cut} should fail"
        );
    }

    // Trailing byte must fail
    let mut with_trailing = encoded.clone();
    with_trailing.push(0);
    assert_eq!(
        decode_snapshot(&with_trailing).unwrap_err(),
        Error::CorruptFrame
    );

    // Every single bit flip across header, body, and CRC must fail
    for byte_idx in 0..encoded.len() {
        for bit in 0..8 {
            let mut mutated = encoded.clone();
            mutated[byte_idx] ^= 1u8 << bit;
            assert_eq!(
                decode_snapshot(&mutated).unwrap_err(),
                Error::CorruptFrame,
                "bit flip at byte {byte_idx} bit {bit} should fail"
            );
        }
    }
}

#[test]
fn snapshot_rejects_semantic_corruption_and_populated_rev0_even_with_valid_crc() {
    let mut tmp = [0u8; 32];

    // Populated Revision(0) rejected on both encode AND decode
    let mut non_empty = BTreeMap::new();
    non_empty.insert(
        OwnedStateKey::new("a.key").unwrap(),
        OwnedStateValue::Bool(true),
    );
    assert_eq!(
        encode_snapshot(Revision(0), 0, &non_empty).unwrap_err(),
        Error::InvalidInput
    );
    let mut rev0_pop = make_header(SNAPSHOT_VERSION, 0, 0, 0, 1);
    let n = StateKey::new("a.key").unwrap().encode(&mut tmp).unwrap();
    rev0_pop.extend_from_slice(&tmp[..n]);
    let n = StateValue::Bool(true).encode(&mut tmp).unwrap();
    rev0_pop.extend_from_slice(&tmp[..n]);
    assert_eq!(
        decode_snapshot(&write_snapshot_with_valid_crc(rev0_pop)).unwrap_err(),
        Error::CorruptFrame
    );

    // Bad magic
    let mut bad_magic = make_header(SNAPSHOT_VERSION, 0, 1, 0, 0);
    bad_magic[0..4].copy_from_slice(b"KST9");
    assert_eq!(
        decode_snapshot(&write_snapshot_with_valid_crc(bad_magic)).unwrap_err(),
        Error::CorruptFrame
    );

    // Unsupported versions
    for bad_ver in [0u16, 2, u16::MAX] {
        let buf = write_snapshot_with_valid_crc(make_header(bad_ver, 0, 1, 0, 0));
        assert_eq!(decode_snapshot(&buf).unwrap_err(), Error::CorruptFrame);
    }

    // Non-zero flags
    let bad_flags = write_snapshot_with_valid_crc(make_header(SNAPSHOT_VERSION, 1, 1, 0, 0));
    assert_eq!(
        decode_snapshot(&bad_flags).unwrap_err(),
        Error::CorruptFrame
    );

    // Malicious entry_count overflow (u32::MAX and MAX_SNAPSHOT_ENTRIES + 1)
    let huge_count =
        write_snapshot_with_valid_crc(make_header(SNAPSHOT_VERSION, 0, 1, 0, u32::MAX));
    assert_eq!(
        decode_snapshot(&huge_count).unwrap_err(),
        Error::CorruptFrame
    );
    let over_max_entries = write_snapshot_with_valid_crc(make_header(
        SNAPSHOT_VERSION,
        0,
        1,
        0,
        (MAX_SNAPSHOT_ENTRIES + 1) as u32,
    ));
    assert_eq!(
        decode_snapshot(&over_max_entries).unwrap_err(),
        Error::CorruptFrame
    );

    // Unsorted keys ("b" before "a") with valid CRC
    let mut unsorted = make_header(SNAPSHOT_VERSION, 0, 1, 0, 2);
    let n = StateKey::new("b.key").unwrap().encode(&mut tmp).unwrap();
    unsorted.extend_from_slice(&tmp[..n]);
    let n = StateValue::Bool(true).encode(&mut tmp).unwrap();
    unsorted.extend_from_slice(&tmp[..n]);
    let n = StateKey::new("a.key").unwrap().encode(&mut tmp).unwrap();
    unsorted.extend_from_slice(&tmp[..n]);
    let n = StateValue::Bool(false).encode(&mut tmp).unwrap();
    unsorted.extend_from_slice(&tmp[..n]);
    assert_eq!(
        decode_snapshot(&write_snapshot_with_valid_crc(unsorted)).unwrap_err(),
        Error::CorruptFrame
    );

    // Duplicate keys ("a.key" twice) with valid CRC
    let mut dup = make_header(SNAPSHOT_VERSION, 0, 1, 0, 2);
    for _ in 0..2 {
        let n = StateKey::new("a.key").unwrap().encode(&mut tmp).unwrap();
        dup.extend_from_slice(&tmp[..n]);
        let n = StateValue::Uint(1).encode(&mut tmp).unwrap();
        dup.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(
        decode_snapshot(&write_snapshot_with_valid_crc(dup)).unwrap_err(),
        Error::CorruptFrame
    );

    // Invalid key ("BadKey" uppercase) with valid CRC
    let mut bad_key = make_header(SNAPSHOT_VERSION, 0, 1, 0, 1);
    bad_key.extend_from_slice(&6u16.to_le_bytes());
    bad_key.extend_from_slice(b"BadKey");
    bad_key.extend_from_slice(&[1u8, 1u8]);
    assert_eq!(
        decode_snapshot(&write_snapshot_with_valid_crc(bad_key)).unwrap_err(),
        Error::CorruptFrame
    );

    // Invalid bool byte (2) with valid CRC
    let mut bad_bool = make_header(SNAPSHOT_VERSION, 0, 1, 0, 1);
    let n = StateKey::new("ok.key").unwrap().encode(&mut tmp).unwrap();
    bad_bool.extend_from_slice(&tmp[..n]);
    bad_bool.extend_from_slice(&[1u8, 2u8]);
    assert_eq!(
        decode_snapshot(&write_snapshot_with_valid_crc(bad_bool)).unwrap_err(),
        Error::CorruptFrame
    );

    // Trailing unconsumed body byte with valid CRC
    let mut trailing_body = make_header(SNAPSHOT_VERSION, 0, 1, 0, 0);
    trailing_body.push(0xFF);
    assert_eq!(
        decode_snapshot(&write_snapshot_with_valid_crc(trailing_body)).unwrap_err(),
        Error::CorruptFrame
    );

    // Oversized buffer > MAX_SNAPSHOT_BYTES rejected immediately
    let oversized = vec![0u8; MAX_SNAPSHOT_BYTES + 1];
    assert_eq!(
        decode_snapshot(&oversized).unwrap_err(),
        Error::CorruptFrame
    );
}

#[test]
fn encode_rejects_oversized_values_and_snapshot_limits() {
    let mut map = BTreeMap::new();
    map.insert(
        OwnedStateKey::new("bad.text").unwrap(),
        OwnedStateValue::Text("a".repeat(MAX_STR_VALUE_LEN + 1)),
    );
    assert_eq!(
        encode_snapshot(Revision(1), 0, &map).unwrap_err(),
        Error::InvalidInput
    );

    let mut map_bytes = BTreeMap::new();
    map_bytes.insert(
        OwnedStateKey::new("bad.bytes").unwrap(),
        OwnedStateValue::Bytes(vec![0u8; MAX_BYTES_VALUE_LEN + 1]),
    );
    assert_eq!(
        encode_snapshot(Revision(1), 0, &map_bytes).unwrap_err(),
        Error::InvalidInput
    );

    // Exceeding MAX_SNAPSHOT_BYTES via many max-size entries (16 MiB / ~1036 B = ~16_200 entries)
    let mut huge_map = BTreeMap::new();
    let max_val = OwnedStateValue::Bytes(vec![0x5Au8; MAX_BYTES_VALUE_LEN]);
    for i in 0..16_500u32 {
        huge_map.insert(
            OwnedStateKey::new(format!("k{i:05}")).unwrap(),
            max_val.clone(),
        );
    }
    assert_eq!(
        encode_snapshot(Revision(1), 0, &huge_map).unwrap_err(),
        Error::InvalidInput
    );
}

#[test]
fn change_batch_frame_round_trip_boundaries_and_rejection() {
    let batch = StateChangeBatch {
        revision: Revision(12),
        chunk_index: 1,
        chunk_total: 3,
        changes: vec![
            StateChange {
                key: OwnedStateKey::new("audio.volume").unwrap(),
                value: Some(OwnedStateValue::Uint(75)),
            },
            StateChange {
                key: OwnedStateKey::new("display.night").unwrap(),
                value: None,
            },
            StateChange {
                key: OwnedStateKey::new("shell.theme").unwrap(),
                value: Some(OwnedStateValue::Text(String::from("dark"))),
            },
        ],
    };

    let raw = encode_change_batch(&batch).unwrap();
    assert_eq!(&raw[0..4], &BATCH_MAGIC);
    assert_eq!(u16::from_le_bytes([raw[4], raw[5]]), BATCH_VERSION);
    assert_eq!(decode_change_batch(&raw).unwrap(), batch);

    let framed = encode_change_batch_frame(99, &batch).unwrap();
    let (hdr, decoded) = decode_change_batch_frame(&framed).unwrap();
    assert_eq!(hdr.kind, FrameKind::Event);
    assert_eq!(hdr.flags, STATE_UPDATE_EVENT_FLAGS);
    assert_eq!(hdr.seq, 99);
    assert_eq!(decoded, batch);

    // Invalid chunk metadata rejected on both encode and decode
    for (idx, total) in [(0u16, 0u16), (1, 1), (3, 3), (5, 2)] {
        let bad = StateChangeBatch {
            revision: Revision(1),
            chunk_index: idx,
            chunk_total: total,
            changes: Vec::new(),
        };
        assert_eq!(encode_change_batch(&bad).unwrap_err(), Error::InvalidInput);
        let raw_bad = make_batch_header(BATCH_VERSION, 0, 1, idx, total, 0);
        assert_eq!(
            decode_change_batch(&raw_bad).unwrap_err(),
            Error::CorruptFrame
        );
    }

    // Malformed change_count overflow
    let huge_count = make_batch_header(BATCH_VERSION, 0, 1, 0, 1, u32::MAX);
    assert_eq!(
        decode_change_batch(&huge_count).unwrap_err(),
        Error::CorruptFrame
    );

    // Duplicate & unsorted keys in batch payload
    let mut tmp = [0u8; 32];
    let mut dup_batch = make_batch_header(BATCH_VERSION, 0, 1, 0, 1, 2);
    for _ in 0..2 {
        let n = StateKey::new("a.key").unwrap().encode(&mut tmp).unwrap();
        dup_batch.extend_from_slice(&tmp[..n]);
        dup_batch.push(0); // delete
    }
    assert_eq!(
        decode_change_batch(&dup_batch).unwrap_err(),
        Error::CorruptFrame
    );

    let mut unsorted_batch = make_batch_header(BATCH_VERSION, 0, 1, 0, 1, 2);
    let n = StateKey::new("b.key").unwrap().encode(&mut tmp).unwrap();
    unsorted_batch.extend_from_slice(&tmp[..n]);
    unsorted_batch.push(0);
    let n = StateKey::new("a.key").unwrap().encode(&mut tmp).unwrap();
    unsorted_batch.extend_from_slice(&tmp[..n]);
    unsorted_batch.push(0);
    assert_eq!(
        decode_change_batch(&unsorted_batch).unwrap_err(),
        Error::CorruptFrame
    );

    // Invalid op byte (2)
    let mut bad_op = make_batch_header(BATCH_VERSION, 0, 1, 0, 1, 1);
    let n = StateKey::new("a.key").unwrap().encode(&mut tmp).unwrap();
    bad_op.extend_from_slice(&tmp[..n]);
    bad_op.push(2);
    assert_eq!(
        decode_change_batch(&bad_op).unwrap_err(),
        Error::CorruptFrame
    );

    // Trailing byte inside batch payload
    let mut trailing_payload = raw.clone();
    trailing_payload.push(0);
    assert_eq!(
        decode_change_batch(&trailing_payload).unwrap_err(),
        Error::CorruptFrame
    );

    // Exact MAX_PAYLOAD_LEN boundary: construct a batch whose encoded payload == MAX_PAYLOAD_LEN
    // Header = 24 bytes; remaining = 65512 bytes.
    // 63 entries of key "k000" (2+4=6B) + op(1B) + Bytes(3+1024=1027B) = 1034B * 63 = 65142B.
    // Remaining = 65512 - 65142 = 370B -> 1 entry of key "k063" (6B) + op(1B) + Bytes(3+360=363B) = 370B.
    let mut exact_changes = Vec::with_capacity(64);
    for i in 0..63u32 {
        exact_changes.push(StateChange {
            key: OwnedStateKey::new(format!("k{i:03}")).unwrap(),
            value: Some(OwnedStateValue::Bytes(vec![0x11u8; 1024])),
        });
    }
    exact_changes.push(StateChange {
        key: OwnedStateKey::new("k063").unwrap(),
        value: Some(OwnedStateValue::Bytes(vec![0x22u8; 360])),
    });
    let exact_batch = StateChangeBatch {
        revision: Revision(5),
        chunk_index: 0,
        chunk_total: 1,
        changes: exact_changes.clone(),
    };
    let exact_raw = encode_change_batch(&exact_batch).unwrap();
    assert_eq!(exact_raw.len(), MAX_PAYLOAD_LEN);
    let exact_frame = encode_change_batch_frame(7, &exact_batch).unwrap();
    assert_eq!(exact_frame.len(), FRAME_HEADER_LEN + MAX_PAYLOAD_LEN);
    let (_ehdr, edec) = decode_change_batch_frame(&exact_frame).unwrap();
    assert_eq!(edec, exact_batch);

    // 1 byte over MAX_PAYLOAD_LEN must fail cleanly on encode
    let mut over_changes = exact_changes;
    over_changes[63].value = Some(OwnedStateValue::Bytes(vec![0x22u8; 361]));
    let over_batch = StateChangeBatch {
        revision: Revision(5),
        chunk_index: 0,
        chunk_total: 1,
        changes: over_changes,
    };
    assert_eq!(
        encode_change_batch(&over_batch).unwrap_err(),
        Error::InvalidInput
    );

    // Wrong FrameKind must be rejected
    let mut wrong_kind = vec![0u8; FRAME_HEADER_LEN + raw.len()];
    encode_frame(
        FrameKind::Request,
        STATE_UPDATE_EVENT_FLAGS,
        1,
        &raw,
        &mut wrong_kind,
    )
    .unwrap();
    assert_eq!(
        decode_change_batch_frame(&wrong_kind).unwrap_err(),
        Error::CorruptFrame
    );

    // Wrong event flags must be rejected
    let mut wrong_flags = vec![0u8; FRAME_HEADER_LEN + raw.len()];
    encode_frame(FrameKind::Event, 0, 1, &raw, &mut wrong_flags).unwrap();
    assert_eq!(
        decode_change_batch_frame(&wrong_flags).unwrap_err(),
        Error::CorruptFrame
    );

    // Trailing byte on outer frame must be rejected
    let mut trailing = framed.clone();
    trailing.push(0);
    assert_eq!(
        decode_change_batch_frame(&trailing).unwrap_err(),
        Error::CorruptFrame
    );

    // Prefix validation
    assert!(validate_prefix("").is_ok());
    assert!(validate_prefix("display.").is_ok());
    assert!(validate_prefix("display.scale").is_ok());
    assert_eq!(
        validate_prefix(".display").unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(validate_prefix("a..b").unwrap_err(), Error::InvalidInput);
    assert_eq!(validate_prefix("Bad").unwrap_err(), Error::InvalidInput);
    assert_eq!(
        validate_prefix(&"a".repeat(MAX_KEY_LEN + 1)).unwrap_err(),
        Error::InvalidInput
    );
}

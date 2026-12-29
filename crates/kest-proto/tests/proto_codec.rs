//! Round-trip, corruption, truncation, golden-wire, and bounds tests for `kest-proto`.

use kest_proto::{
    CapabilityGrant, CapabilityKind, Error, ErrorCode, FRAME_HEADER_LEN, FRAME_MAGIC, FrameKind,
    MAX_BYTES_VALUE_LEN, MAX_KEY_LEN, MAX_PAYLOAD_LEN, MAX_STR_VALUE_LEN, PROTO_VERSION, Revision,
    ServiceId, ServiceState, StateEntry, StateKey, StateValue, crc32, decode_frame,
    decode_frame_exact, encode_frame,
};

#[test]
fn crc32_known_answer_vector() {
    // Standard IEEE 802.3 CRC-32 check value for ASCII "123456789".
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0x0000_0000);
}

#[test]
fn golden_wire_tags_and_frame_layout() {
    assert_eq!(FrameKind::Request.to_u16(), 1);
    assert_eq!(FrameKind::Response.to_u16(), 2);
    assert_eq!(FrameKind::Event.to_u16(), 3);
    assert_eq!(FrameKind::Error.to_u16(), 4);
    assert_eq!(FrameKind::Ping.to_u16(), 5);
    assert_eq!(FrameKind::Pong.to_u16(), 6);
    assert_eq!(FrameKind::from_u16(0), None);
    assert_eq!(FrameKind::from_u16(7), None);

    let caps = [
        (CapabilityKind::ReadPath, 1),
        (CapabilityKind::WritePath, 2),
        (CapabilityKind::NetClient, 3),
        (CapabilityKind::NetBind, 4),
        (CapabilityKind::Display, 5),
        (CapabilityKind::Input, 6),
        (CapabilityKind::Audio, 7),
        (CapabilityKind::Power, 8),
        (CapabilityKind::IpcConnect, 9),
        (CapabilityKind::ProcessSpawn, 10),
    ];
    for (kind, wire) in caps {
        assert_eq!(kind.to_u8(), wire);
        assert_eq!(CapabilityKind::from_u8(wire), Some(kind));
    }
    assert_eq!(CapabilityKind::from_u8(0), None);
    assert_eq!(CapabilityKind::from_u8(11), None);

    // Golden StateValue wire tags.
    let mut b = [0u8; 32];
    assert_eq!(StateValue::Bool(true).encode(&mut b).unwrap(), 2);
    assert_eq!(&b[..2], &[1, 1]);
    assert_eq!(StateValue::Int(-1).encode(&mut b).unwrap(), 9);
    assert_eq!(
        &b[..9],
        &[2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    );
    assert_eq!(StateValue::Uint(0x0102).encode(&mut b).unwrap(), 9);
    assert_eq!(&b[..9], &[3, 0x02, 0x01, 0, 0, 0, 0, 0, 0]);
    assert_eq!(StateValue::Text("hi").encode(&mut b).unwrap(), 5);
    assert_eq!(&b[..5], &[4, 2, 0, b'h', b'i']);
    assert_eq!(StateValue::Bytes(&[9, 8]).encode(&mut b).unwrap(), 5);
    assert_eq!(&b[..5], &[5, 2, 0, 9, 8]);

    // Golden FrameHeader byte layout check.
    let mut fbuf = [0u8; 64];
    let n = encode_frame(FrameKind::Ping, 0x1122_3344, 0x5566_7788, b"ok", &mut fbuf).unwrap();
    assert_eq!(n, FRAME_HEADER_LEN + 2);
    assert_eq!(&fbuf[0..4], b"KEST");
    assert_eq!(&fbuf[4..6], &[1, 0]); // version = 1 LE
    assert_eq!(&fbuf[6..8], &[5, 0]); // FrameKind::Ping = 5 LE
    assert_eq!(&fbuf[8..12], &[0x44, 0x33, 0x22, 0x11]); // flags LE
    assert_eq!(&fbuf[12..16], &[0x88, 0x77, 0x66, 0x55]); // seq LE
    assert_eq!(&fbuf[16..20], &[2, 0, 0, 0]); // payload_len = 2 LE
    assert_eq!(&fbuf[24..26], b"ok");
}

#[test]
fn error_wire_codes_round_trip() {
    let all = [
        (ErrorCode::NotFound, 1),
        (ErrorCode::PermissionDenied, 2),
        (ErrorCode::AlreadyExists, 3),
        (ErrorCode::InvalidInput, 4),
        (ErrorCode::Io, 5),
        (ErrorCode::TimedOut, 6),
        (ErrorCode::BrokenPipe, 7),
        (ErrorCode::WouldBlock, 8),
        (ErrorCode::PowerCut, 9),
        (ErrorCode::Unavailable, 10),
        (ErrorCode::CorruptFrame, 11),
        (ErrorCode::Internal, 12),
    ];
    for (err, code) in all {
        assert_eq!(err.to_u16(), code);
        assert_eq!(ErrorCode::from_u16(code), Some(err));
        assert_eq!(err.code(), err);
        assert!(!err.as_str().is_empty());
    }
    assert_eq!(ErrorCode::from_u16(0), None);
    assert_eq!(ErrorCode::from_u16(13), None);
    assert_eq!(ErrorCode::from_u16(u16::MAX), None);
}

#[test]
fn frame_round_trip_all_kinds_and_exact_decoding() {
    let kinds = [
        FrameKind::Request,
        FrameKind::Response,
        FrameKind::Event,
        FrameKind::Error,
        FrameKind::Ping,
        FrameKind::Pong,
    ];
    let mut stream = vec![0u8; 512];
    let mut cursor = 0;

    for (i, &kind) in kinds.iter().enumerate() {
        let payload = if i == 0 {
            &b""[..]
        } else {
            &b"kest-ipc-payload"[..]
        };
        let written = encode_frame(
            kind,
            i as u32,
            100 + i as u32,
            payload,
            &mut stream[cursor..],
        )
        .expect("encode should succeed");
        // Single-frame exact decode succeeds on exact slice and rejects trailing byte.
        let (ehdr, epayload) = decode_frame_exact(&stream[cursor..cursor + written]).unwrap();
        assert_eq!(ehdr.kind, kind);
        assert_eq!(epayload, payload);
        if cursor + written < stream.len() {
            assert_eq!(
                decode_frame_exact(&stream[cursor..cursor + written + 1]),
                Err(Error::CorruptFrame)
            );
        }
        cursor += written;
    }

    let mut read_pos = 0;
    for (i, &kind) in kinds.iter().enumerate() {
        let (hdr, payload, consumed) =
            decode_frame(&stream[read_pos..cursor]).expect("decode should succeed");
        assert_eq!(hdr.version, PROTO_VERSION);
        assert_eq!(hdr.kind, kind);
        assert_eq!(hdr.flags, i as u32);
        assert_eq!(hdr.seq, 100 + i as u32);
        let expected = if i == 0 {
            &b""[..]
        } else {
            &b"kest-ipc-payload"[..]
        };
        assert_eq!(payload, expected);
        assert_eq!(consumed, FRAME_HEADER_LEN + expected.len());
        read_pos += consumed;
    }
    assert_eq!(read_pos, cursor);
}

#[test]
fn frame_rejects_truncation_bad_magic_version_kind_and_checksum() {
    let payload = b"important state update";
    let mut buf = [0u8; 128];
    let n = encode_frame(FrameKind::Event, 7, 42, payload, &mut buf).unwrap();

    assert_eq!(
        decode_frame(&buf[..FRAME_HEADER_LEN - 1]),
        Err(Error::CorruptFrame)
    );
    assert_eq!(decode_frame(&buf[..n - 1]), Err(Error::CorruptFrame));

    let mut bad_magic = buf;
    bad_magic[0] ^= 0xFF;
    assert_eq!(decode_frame(&bad_magic[..n]), Err(Error::CorruptFrame));
    assert_eq!(&buf[0..4], &FRAME_MAGIC);

    let mut bad_ver = buf;
    bad_ver[4..6].copy_from_slice(&(PROTO_VERSION + 1).to_le_bytes());
    assert_eq!(decode_frame(&bad_ver[..n]), Err(Error::CorruptFrame));

    let mut bad_kind = buf;
    bad_kind[6..8].copy_from_slice(&999u16.to_le_bytes());
    assert_eq!(decode_frame(&bad_kind[..n]), Err(Error::CorruptFrame));

    let mut bad_payload = buf;
    bad_payload[FRAME_HEADER_LEN] ^= 0x01;
    assert_eq!(decode_frame(&bad_payload[..n]), Err(Error::CorruptFrame));

    let mut bad_seq = buf;
    bad_seq[12] ^= 0x01;
    assert_eq!(decode_frame(&bad_seq[..n]), Err(Error::CorruptFrame));
}

#[test]
fn failed_encode_writes_zero_partial_bytes() {
    let sentinel = [0xAAu8; 8];

    // StateValue::Text with too-small buffer writes 0 bytes (even tag byte stays untouched).
    let mut out = sentinel;
    assert_eq!(
        StateValue::Text("abcdef").encode(&mut out[..4]),
        Err(Error::InvalidInput)
    );
    assert_eq!(out, sentinel);

    // CapabilityGrant with too-small buffer writes 0 bytes.
    let grant = CapabilityGrant::new(CapabilityKind::WritePath, "/data/home", false).unwrap();
    let mut gout = sentinel;
    assert_eq!(grant.encode(&mut gout[..5]), Err(Error::InvalidInput));
    assert_eq!(gout, sentinel);

    // StateEntry with too-small buffer writes 0 bytes.
    let entry = StateEntry {
        key: StateKey::new("a.b").unwrap(),
        revision: Revision(1),
        value: StateValue::Uint(9),
    };
    let mut eout = [0x55u8; 16];
    assert_eq!(entry.encode(&mut eout[..10]), Err(Error::InvalidInput));
    assert_eq!(eout, [0x55u8; 16]);
}

#[test]
fn frame_rejects_overflow_and_small_output_buffer() {
    let huge = vec![0u8; MAX_PAYLOAD_LEN + 1];
    let mut out = vec![0u8; FRAME_HEADER_LEN + MAX_PAYLOAD_LEN + 16];
    assert_eq!(
        encode_frame(FrameKind::Request, 0, 1, &huge, &mut out),
        Err(Error::InvalidInput)
    );

    let mut tiny = [0xCCu8; FRAME_HEADER_LEN + 3];
    assert_eq!(
        encode_frame(FrameKind::Request, 0, 1, b"abcd", &mut tiny),
        Err(Error::InvalidInput)
    );
    assert_eq!(tiny, [0xCCu8; FRAME_HEADER_LEN + 3]);

    let mut crafted = [0u8; FRAME_HEADER_LEN + 8];
    crafted[0..4].copy_from_slice(&FRAME_MAGIC);
    crafted[4..6].copy_from_slice(&PROTO_VERSION.to_le_bytes());
    crafted[6..8].copy_from_slice(&FrameKind::Request.to_u16().to_le_bytes());
    crafted[16..20].copy_from_slice(&((MAX_PAYLOAD_LEN as u32) + 1).to_le_bytes());
    assert_eq!(decode_frame(&crafted), Err(Error::CorruptFrame));
}

#[test]
fn state_schema_round_trip_and_validation() {
    let key = StateKey::new("desktop.theme.mode").unwrap();
    let rev = Revision(9).next().unwrap();
    assert_eq!(rev, Revision(10));
    assert_eq!(Revision(u64::MAX).next(), None);

    let values = [
        StateValue::Bool(true),
        StateValue::Bool(false),
        StateValue::Int(-42_000),
        StateValue::Uint(9_999_999),
        StateValue::Text("dark"),
        StateValue::Bytes(&[1, 2, 3, 250]),
    ];

    let mut buf = [0u8; 256];
    for val in values {
        let entry = StateEntry {
            key,
            revision: rev,
            value: val,
        };
        let n = entry.encode(&mut buf).unwrap();
        let (decoded, used) = StateEntry::decode(&buf[..n]).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(used, n);
        assert_eq!(StateEntry::decode_exact(&buf[..n]).unwrap(), entry);
        assert_eq!(
            StateEntry::decode_exact(&buf[..n + 1]),
            Err(Error::CorruptFrame)
        );
        assert_eq!(StateEntry::decode(&buf[..n - 1]), Err(Error::CorruptFrame));
    }

    assert_eq!(StateKey::new(""), Err(Error::InvalidInput));
    assert_eq!(StateKey::new(".leading"), Err(Error::InvalidInput));
    assert_eq!(StateKey::new("trailing."), Err(Error::InvalidInput));
    assert_eq!(StateKey::new("double..dot"), Err(Error::InvalidInput));
    assert_eq!(StateKey::new("Upper.Case"), Err(Error::InvalidInput));
    let long_key = "a".repeat(MAX_KEY_LEN + 1);
    assert_eq!(StateKey::new(&long_key), Err(Error::InvalidInput));

    let long_text = "x".repeat(MAX_STR_VALUE_LEN + 1);
    assert_eq!(
        StateValue::Text(&long_text).encode(&mut vec![0u8; MAX_STR_VALUE_LEN + 16]),
        Err(Error::InvalidInput)
    );
    let long_bytes = vec![0u8; MAX_BYTES_VALUE_LEN + 1];
    assert_eq!(
        StateValue::Bytes(&long_bytes).encode(&mut vec![0u8; MAX_BYTES_VALUE_LEN + 16]),
        Err(Error::InvalidInput)
    );

    assert_eq!(StateValue::decode(&[]), Err(Error::CorruptFrame));
    assert_eq!(StateValue::decode(&[99, 0]), Err(Error::CorruptFrame));
    assert_eq!(StateValue::decode(&[1, 2]), Err(Error::CorruptFrame));
    assert_eq!(
        StateValue::decode(&[4, 2, 0, 0xFF, 0xFE]),
        Err(Error::CorruptFrame)
    );
    assert_eq!(
        StateValue::decode_exact(&[1, 1, 0]),
        Err(Error::CorruptFrame)
    );
}

#[test]
fn service_and_capability_grants_round_trip() {
    let mut buf = [0u8; 128];
    let svc = ServiceId(77);
    let n = svc.encode(&mut buf).unwrap();
    assert_eq!(ServiceId::decode(&buf[..n]), Ok((svc, 4)));
    assert_eq!(ServiceId::decode(&buf[..3]), Err(Error::CorruptFrame));

    for (state, code) in [
        (ServiceState::Stopped, 0),
        (ServiceState::Starting, 1),
        (ServiceState::Running, 2),
        (ServiceState::Stopping, 3),
        (ServiceState::Failed, 4),
    ] {
        assert_eq!(state.to_u8(), code);
        assert_eq!(ServiceState::from_u8(code), Some(state));
    }
    assert_eq!(ServiceState::from_u8(5), None);

    let grant = CapabilityGrant::new(CapabilityKind::ProcessSpawn, "/system/bin", false).unwrap();
    let gn = grant.encode(&mut buf).unwrap();
    assert_eq!(CapabilityGrant::decode(&buf[..gn]), Ok((grant, gn)));
    assert_eq!(CapabilityGrant::decode_exact(&buf[..gn]), Ok(grant));
    assert_eq!(
        CapabilityGrant::decode_exact(&buf[..gn + 1]),
        Err(Error::CorruptFrame)
    );
    assert_eq!(
        CapabilityGrant::decode(&buf[..gn - 1]),
        Err(Error::CorruptFrame)
    );

    assert_eq!(
        CapabilityGrant::new(CapabilityKind::ReadPath, "", true),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        CapabilityGrant::new(CapabilityKind::ReadPath, "/bad\0path", true),
        Err(Error::InvalidInput)
    );
}

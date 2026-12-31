//! Pure-Rust, zero-dependency OpenPGP v4 keyring and detached signature verifier.
//!
//! Supports Ed25519 (RFC 8032, OpenPGP algo 22) and RSA-2048/4096 PKCS#1 v1.5 (RFC 8017,
//! OpenPGP algo 1) over SHA-256 and SHA-512, matching real Arch Linux package signatures.

use std::collections::{BTreeMap, BTreeSet};

use kest_proto::{Error, Result};
use kest_store::Sha256;

/// Supported OpenPGP digest algorithms (weak hashes like MD5/SHA-1 are rejected for signatures).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgo {
    Sha256 = 8,
    Sha512 = 10,
}

impl HashAlgo {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            8 => Some(Self::Sha256),
            10 => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// Supported OpenPGP v4 public key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKeyMaterial {
    Ed25519([u8; 32]),
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

/// Parsed OpenPGP v4 public key indexed by its 20-byte RFC 4880 fingerprint and 8-byte key ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub fingerprint: [u8; 20],
    pub key_id: [u8; 8],
    pub created_unix_s: u64,
    pub material: PublicKeyMaterial,
}

/// Parsed OpenPGP v4 detached signature packet (Tag 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignaturePacket {
    pub sig_type: u8,
    pub pk_algo: u8,
    pub hash_algo: HashAlgo,
    pub hashed_subpackets: Vec<u8>,
    pub created_unix_s: Option<u64>,
    pub expires_unix_s: Option<u64>,
    pub issuer_fingerprint: Option<[u8; 20]>,
    pub issuer_key_id: Option<[u8; 8]>,
    pub hash16: [u8; 2],
    pub sig_data: SignatureMaterial,
}

/// Raw signature MPIs extracted from a Tag 2 signature packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureMaterial {
    Ed25519([u8; 64]),
    Rsa(Vec<u8>),
}

/// Metadata returned when a detached signature cryptographically verifies against a trusted key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub fingerprint: [u8; 20],
    pub key_id: [u8; 8],
    pub hash_algo: HashAlgo,
    pub created_unix_s: u64,
}

/// In-memory keyring of trusted OpenPGP v4 public keys.
#[derive(Clone, Debug, Default)]
pub struct Keyring {
    by_fp: BTreeMap<[u8; 20], PublicKey>,
    by_id: BTreeMap<[u8; 8], Vec<[u8; 20]>>,
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.by_fp.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_fp.len()
    }

    pub fn insert(&mut self, key: PublicKey) {
        let fp = key.fingerprint;
        let id = key.key_id;
        self.by_fp.insert(fp, key);
        let list = self.by_id.entry(id).or_default();
        if !list.contains(&fp) {
            list.push(fp);
        }
    }

    pub fn remove_by_fingerprint(&mut self, fp: &[u8; 20]) {
        if let Some(removed) = self.by_fp.remove(fp)
            && let Some(list) = self.by_id.get_mut(&removed.key_id)
        {
            list.retain(|f| f != fp);
            if list.is_empty() {
                self.by_id.remove(&removed.key_id);
            }
        }
    }

    pub fn contains_issuer(&self, fp: Option<&[u8; 20]>, key_id: Option<&[u8; 8]>) -> bool {
        if let Some(f) = fp {
            return self.by_fp.contains_key(f);
        }
        if let Some(id) = key_id {
            return self.by_id.get(id).is_some_and(|v| !v.is_empty());
        }
        false
    }

    /// Parse binary or ASCII-armored OpenPGP keyring bytes (e.g. `archlinux.gpg`), indexing
    /// Tag 6 v4 primary keys and binding-verified Tag 14 subkeys while cryptographically verifying
    /// `0x20` primary revocations (purging primary + all its subkeys) and `0x28` subkey revocations.
    pub fn from_openpgp_bytes(raw: &[u8]) -> Result<Self> {
        let owned;
        let bin: &[u8] = if !raw.is_empty() && (raw[0] & 0x80) == 0 {
            owned = dearmor_openpgp(raw)?;
            &owned
        } else {
            raw
        };
        let mut kr = Self::new();
        let mut revoked_fps: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut cur_primary: Option<(PublicKey, Vec<u8>)> = None;
        let mut primary_revoked = false;
        let mut primary_subkeys: Vec<[u8; 20]> = Vec::new();
        let mut cur_subkey: Option<(PublicKey, Vec<u8>)> = None;
        let mut offset = 0usize;
        while offset < bin.len() {
            let (tag, body, next) = read_packet(bin, offset)?;
            offset = next;
            match tag {
                6 => {
                    cur_subkey = None;
                    primary_subkeys.clear();
                    if let Ok(key) = parse_v4_public_key(body) {
                        primary_revoked = revoked_fps.contains(&key.fingerprint);
                        if !primary_revoked {
                            kr.insert(key.clone());
                        }
                        cur_primary = Some((key, body.to_vec()));
                    } else {
                        cur_primary = None;
                        primary_revoked = true;
                    }
                }
                14 => {
                    cur_subkey = None;
                    if !primary_revoked
                        && cur_primary.is_some()
                        && let Ok(key) = parse_v4_public_key(body)
                        && !revoked_fps.contains(&key.fingerprint)
                    {
                        // Subkey is held pending until a valid 0x18 binding sig from primary verifies.
                        cur_subkey = Some((key, body.to_vec()));
                    }
                }
                2 => {
                    if let Ok(sig) = parse_raw_v4_sig_packet(body) {
                        match sig.sig_type {
                            0x20 => {
                                // Primary key self-revocation over 0x99 || be16(pk_len) || pk_body.
                                if let Some((ref pk, ref pk_body)) = cur_primary
                                    && verify_key_cert_sig(pk, pk_body, None, &sig)
                                {
                                    primary_revoked = true;
                                    cur_subkey = None;
                                    revoked_fps.insert(pk.fingerprint);
                                    kr.remove_by_fingerprint(&pk.fingerprint);
                                    for sub_fp in primary_subkeys.drain(..) {
                                        revoked_fps.insert(sub_fp);
                                        kr.remove_by_fingerprint(&sub_fp);
                                    }
                                }
                            }
                            0x18 => {
                                // Subkey binding signature issued by current unrevoked primary key.
                                if !primary_revoked
                                    && let (Some((pk, pk_body)), Some((sub, sub_body))) =
                                        (&cur_primary, &cur_subkey)
                                    && !revoked_fps.contains(&sub.fingerprint)
                                    && verify_key_cert_sig(pk, pk_body, Some(sub_body), &sig)
                                {
                                    primary_subkeys.push(sub.fingerprint);
                                    kr.insert(sub.clone());
                                }
                            }
                            0x28 => {
                                // Subkey revocation signature issued by primary key.
                                if let (Some((pk, pk_body)), Some((sub, sub_body))) =
                                    (&cur_primary, &cur_subkey)
                                    && verify_key_cert_sig(pk, pk_body, Some(sub_body), &sig)
                                {
                                    revoked_fps.insert(sub.fingerprint);
                                    kr.remove_by_fingerprint(&sub.fingerprint);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(kr)
    }

    /// Verify a detached OpenPGP v4 signature against `data` at wall-clock `now_unix_s`.
    pub fn verify_detached(
        &self,
        data: &[u8],
        sig_bytes: &[u8],
        now_unix_s: u64,
    ) -> Result<VerifiedSignature> {
        let sig = parse_signature_packet(sig_bytes)?;
        let created = sig.created_unix_s.ok_or(Error::CorruptFrame)?;
        if now_unix_s > 0 {
            if created > now_unix_s.saturating_add(300) {
                return Err(Error::PermissionDenied);
            }
            if let Some(exp) = sig.expires_unix_s
                && now_unix_s >= exp
            {
                return Err(Error::PermissionDenied);
            }
        }

        let candidates = self.lookup_candidates(&sig);
        if candidates.is_empty() {
            return Err(Error::PermissionDenied);
        }

        let digest = compute_v4_sig_digest(data, &sig);
        if digest.len() < 2 || digest[0] != sig.hash16[0] || digest[1] != sig.hash16[1] {
            return Err(Error::PermissionDenied);
        }

        for key in candidates {
            let ok = match (&key.material, &sig.sig_data) {
                (PublicKeyMaterial::Ed25519(pk), SignatureMaterial::Ed25519(s)) => {
                    verify_ed25519(pk, &digest, s)
                }
                (PublicKeyMaterial::Rsa { n, e }, SignatureMaterial::Rsa(s)) => {
                    verify_rsa_pkcs1v15(n, e, s, sig.hash_algo, &digest)
                }
                _ => false,
            };
            if ok {
                return Ok(VerifiedSignature {
                    fingerprint: key.fingerprint,
                    key_id: key.key_id,
                    hash_algo: sig.hash_algo,
                    created_unix_s: created,
                });
            }
        }
        Err(Error::PermissionDenied)
    }

    fn lookup_candidates(&self, sig: &SignaturePacket) -> Vec<&PublicKey> {
        let mut out = Vec::new();
        if let Some(fp) = sig.issuer_fingerprint {
            if let Some(k) = self.by_fp.get(&fp) {
                out.push(k);
            }
            return out;
        }
        if let Some(id) = sig.issuer_key_id
            && let Some(fps) = self.by_id.get(&id)
        {
            for fp in fps {
                if let Some(k) = self.by_fp.get(fp) {
                    out.push(k);
                }
            }
        }
        out
    }
}

/// Parse an OpenPGP v4 Tag 2 detached binary signature packet (`sig_type == 0x00`).
pub fn parse_signature_packet(raw: &[u8]) -> Result<SignaturePacket> {
    let (tag, body, next) = read_packet(raw, 0)?;
    if tag != 2 || next != raw.len() {
        return Err(Error::CorruptFrame);
    }
    let sig = parse_raw_v4_sig_packet(body)?;
    if sig.sig_type != 0x00 {
        return Err(Error::CorruptFrame);
    }
    Ok(sig)
}

fn parse_raw_v4_sig_packet(body: &[u8]) -> Result<SignaturePacket> {
    if body.len() < 10 || body[0] != 4 {
        return Err(Error::CorruptFrame);
    }
    let sig_type = body[1];
    let pk_algo = body[2];
    let hash_algo = HashAlgo::from_u8(body[3]).ok_or(Error::CorruptFrame)?;
    let hashed_len = u16::from_be_bytes([body[4], body[5]]) as usize;
    let hashed_end = 6usize.checked_add(hashed_len).ok_or(Error::CorruptFrame)?;
    if hashed_end + 2 > body.len() {
        return Err(Error::CorruptFrame);
    }
    let hashed_subpackets = body[6..hashed_end].to_vec();

    let unhashed_len = u16::from_be_bytes([body[hashed_end], body[hashed_end + 1]]) as usize;
    let unhashed_start = hashed_end + 2;
    let unhashed_end = unhashed_start
        .checked_add(unhashed_len)
        .ok_or(Error::CorruptFrame)?;
    if unhashed_end + 2 > body.len() {
        return Err(Error::CorruptFrame);
    }
    let unhashed_subpackets = &body[unhashed_start..unhashed_end];

    let hash16 = [body[unhashed_end], body[unhashed_end + 1]];
    let mpi_slice = &body[unhashed_end + 2..];

    let (created_unix_s, expire_delta, hashed_fp, hashed_id) =
        parse_subpackets(&hashed_subpackets, true)?;
    let (_, _, unhashed_fp, unhashed_id) = parse_subpackets(unhashed_subpackets, false)?;
    let issuer_fp = hashed_fp.or(unhashed_fp);
    // When a fingerprint is present, derive key ID strictly from fp[12..20] (never mismatched unhashed ID).
    let issuer_id = if let Some(fp) = issuer_fp {
        let mut id = [0u8; 8];
        id.copy_from_slice(&fp[12..20]);
        Some(id)
    } else {
        hashed_id.or(unhashed_id)
    };
    let expires_unix_s = match (created_unix_s, expire_delta) {
        (Some(c), Some(d)) if d > 0 => Some(c.saturating_add(d)),
        _ => None,
    };

    let sig_data = match pk_algo {
        1 | 3 => {
            let (s_mpi, consumed) = read_mpi(mpi_slice)?;
            if consumed != mpi_slice.len() || s_mpi.is_empty() {
                return Err(Error::CorruptFrame);
            }
            SignatureMaterial::Rsa(s_mpi.to_vec())
        }
        22 => {
            let (r_mpi, c1) = read_mpi(mpi_slice)?;
            let (s_mpi, c2) = read_mpi(&mpi_slice[c1..])?;
            if c1 + c2 != mpi_slice.len() || r_mpi.len() > 32 || s_mpi.len() > 32 {
                return Err(Error::CorruptFrame);
            }
            let mut sig64 = [0u8; 64];
            sig64[32 - r_mpi.len()..32].copy_from_slice(r_mpi);
            sig64[64 - s_mpi.len()..64].copy_from_slice(s_mpi);
            SignatureMaterial::Ed25519(sig64)
        }
        _ => return Err(Error::CorruptFrame),
    };

    Ok(SignaturePacket {
        sig_type,
        pk_algo,
        hash_algo,
        hashed_subpackets,
        created_unix_s,
        expires_unix_s,
        issuer_fingerprint: issuer_fp,
        issuer_key_id: issuer_id,
        hash16,
        sig_data,
    })
}

fn verify_key_cert_sig(
    primary: &PublicKey,
    pk_body: &[u8],
    sub_body: Option<&[u8]>,
    sig: &SignaturePacket,
) -> bool {
    let Ok(pk_len) = u16::try_from(pk_body.len()) else {
        return false;
    };
    let mut data = Vec::with_capacity(3 + pk_body.len() + sub_body.map_or(0, |s| 3 + s.len()));
    data.push(0x99);
    data.extend_from_slice(&pk_len.to_be_bytes());
    data.extend_from_slice(pk_body);
    if let Some(sb) = sub_body {
        let Ok(sb_len) = u16::try_from(sb.len()) else {
            return false;
        };
        data.push(0x99);
        data.extend_from_slice(&sb_len.to_be_bytes());
        data.extend_from_slice(sb);
    }
    let digest = compute_v4_sig_digest(&data, sig);
    if digest.len() < 2 || digest[0] != sig.hash16[0] || digest[1] != sig.hash16[1] {
        return false;
    }
    match (&primary.material, &sig.sig_data) {
        (PublicKeyMaterial::Ed25519(pk), SignatureMaterial::Ed25519(s)) => {
            verify_ed25519(pk, &digest, s)
        }
        (PublicKeyMaterial::Rsa { n, e }, SignatureMaterial::Rsa(s)) => {
            verify_rsa_pkcs1v15(n, e, s, sig.hash_algo, &digest)
        }
        _ => false,
    }
}

/// Build an RFC 4880 v4 Tag 6 public key packet for an Ed25519 key (useful for tests/tooling).
pub fn encode_ed25519_public_key_packet(pk: &[u8; 32], created_unix_s: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(51);
    body.push(4);
    body.extend_from_slice(&created_unix_s.to_be_bytes());
    body.push(22); // EdDSA
    const ED25519_OID: [u8; 9] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
    body.push(ED25519_OID.len() as u8);
    body.extend_from_slice(&ED25519_OID);
    // MPI: 263 bits (0x0107) -> 0x40 || 32-byte key
    body.extend_from_slice(&263u16.to_be_bytes());
    body.push(0x40);
    body.extend_from_slice(pk);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0xC0 | 6);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

fn crc24_openpgp(data: &[u8]) -> u32 {
    let mut crc = 0x00B7_04CEu32;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn dearmor_openpgp(raw: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::CorruptFrame)?;
    let mut out = Vec::new();
    let mut block_kind: Option<String> = None;
    let mut in_headers = false;
    let mut saw_crc: Option<u32> = None;
    let mut b64 = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line
            .strip_prefix("-----BEGIN PGP ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            if block_kind.is_some() || rest.is_empty() {
                return Err(Error::CorruptFrame);
            }
            block_kind = Some(rest.to_owned());
            in_headers = true;
            saw_crc = None;
            b64.clear();
            continue;
        }
        let Some(ref kind) = block_kind else {
            continue;
        };
        if let Some(rest) = line
            .strip_prefix("-----END PGP ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            if rest != kind {
                return Err(Error::CorruptFrame);
            }
            let decoded = crate::repo::decode_base64(&b64)?;
            if let Some(expected_crc) = saw_crc
                && crc24_openpgp(&decoded) != expected_crc
            {
                return Err(Error::CorruptFrame);
            }
            out.extend_from_slice(&decoded);
            block_kind = None;
            in_headers = false;
            saw_crc = None;
            b64.clear();
            continue;
        }
        if in_headers {
            if line.is_empty() {
                in_headers = false;
            }
            continue;
        }
        if let Some(crc_b64) = line.strip_prefix('=') {
            if saw_crc.is_some() {
                return Err(Error::CorruptFrame);
            }
            let crc_bytes = crate::repo::decode_base64(crc_b64)?;
            if crc_bytes.len() != 3 {
                return Err(Error::CorruptFrame);
            }
            saw_crc = Some(
                (u32::from(crc_bytes[0]) << 16)
                    | (u32::from(crc_bytes[1]) << 8)
                    | u32::from(crc_bytes[2]),
            );
            continue;
        }
        if saw_crc.is_some() {
            return Err(Error::CorruptFrame);
        }
        b64.push_str(line);
    }
    if block_kind.is_some() || out.is_empty() {
        return Err(Error::CorruptFrame);
    }
    Ok(out)
}

fn read_packet(raw: &[u8], offset: usize) -> Result<(u8, &[u8], usize)> {
    if offset >= raw.len() {
        return Err(Error::CorruptFrame);
    }
    let b0 = raw[offset];
    if (b0 & 0x80) == 0 {
        return Err(Error::CorruptFrame);
    }
    let (tag, body_start, body_len) = if (b0 & 0x40) != 0 {
        let tag = b0 & 0x3F;
        if offset + 1 >= raw.len() {
            return Err(Error::CorruptFrame);
        }
        let l0 = raw[offset + 1];
        if l0 < 192 {
            (tag, offset + 2, l0 as usize)
        } else if l0 < 224 {
            if offset + 2 >= raw.len() {
                return Err(Error::CorruptFrame);
            }
            let len = (((l0 as usize) - 192) << 8) + (raw[offset + 2] as usize) + 192;
            (tag, offset + 3, len)
        } else if l0 == 255 {
            if offset + 6 > raw.len() {
                return Err(Error::CorruptFrame);
            }
            let len = u32::from_be_bytes([
                raw[offset + 2],
                raw[offset + 3],
                raw[offset + 4],
                raw[offset + 5],
            ]) as usize;
            (tag, offset + 6, len)
        } else {
            return Err(Error::CorruptFrame);
        }
    } else {
        let tag = (b0 >> 2) & 0x0F;
        match b0 & 0x03 {
            0 => {
                if offset + 2 > raw.len() {
                    return Err(Error::CorruptFrame);
                }
                (tag, offset + 2, raw[offset + 1] as usize)
            }
            1 => {
                if offset + 3 > raw.len() {
                    return Err(Error::CorruptFrame);
                }
                let len = u16::from_be_bytes([raw[offset + 1], raw[offset + 2]]) as usize;
                (tag, offset + 3, len)
            }
            2 => {
                if offset + 5 > raw.len() {
                    return Err(Error::CorruptFrame);
                }
                let len = u32::from_be_bytes([
                    raw[offset + 1],
                    raw[offset + 2],
                    raw[offset + 3],
                    raw[offset + 4],
                ]) as usize;
                (tag, offset + 5, len)
            }
            _ => return Err(Error::CorruptFrame),
        }
    };
    let end = body_start
        .checked_add(body_len)
        .ok_or(Error::CorruptFrame)?;
    if end > raw.len() {
        return Err(Error::CorruptFrame);
    }
    Ok((tag, &raw[body_start..end], end))
}

fn read_mpi(data: &[u8]) -> Result<(&[u8], usize)> {
    if data.len() < 2 {
        return Err(Error::CorruptFrame);
    }
    let bits = u16::from_be_bytes([data[0], data[1]]) as usize;
    let bytes = bits.div_ceil(8);
    if 2 + bytes > data.len() {
        return Err(Error::CorruptFrame);
    }
    Ok((&data[2..2 + bytes], 2 + bytes))
}

fn parse_v4_public_key(body: &[u8]) -> Result<PublicKey> {
    if body.len() < 6 || body[0] != 4 {
        return Err(Error::CorruptFrame);
    }
    let created_unix_s = u64::from(u32::from_be_bytes([body[1], body[2], body[3], body[4]]));
    let pk_algo = body[5];
    let rest = &body[6..];
    let material = match pk_algo {
        1 | 3 => {
            let (n, c1) = read_mpi(rest)?;
            let (e, c2) = read_mpi(&rest[c1..])?;
            let n_bits = BigUint::from_be_bytes(n).bit_len();
            let e_bits = BigUint::from_be_bytes(e).bit_len();
            if c1 + c2 != rest.len()
                || !(2048..=8192).contains(&n_bits)
                || !(2..=64).contains(&e_bits)
            {
                return Err(Error::CorruptFrame);
            }
            PublicKeyMaterial::Rsa {
                n: n.to_vec(),
                e: e.to_vec(),
            }
        }
        22 => {
            if rest.is_empty() {
                return Err(Error::CorruptFrame);
            }
            let oid_len = rest[0] as usize;
            if 1 + oid_len > rest.len() {
                return Err(Error::CorruptFrame);
            }
            const ED25519_OID: [u8; 9] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
            if &rest[1..1 + oid_len] != ED25519_OID.as_slice() {
                return Err(Error::CorruptFrame);
            }
            let (q, consumed) = read_mpi(&rest[1 + oid_len..])?;
            if 1 + oid_len + consumed != rest.len() || q.len() != 33 || q[0] != 0x40 {
                return Err(Error::CorruptFrame);
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&q[1..33]);
            PublicKeyMaterial::Ed25519(pk)
        }
        _ => return Err(Error::CorruptFrame),
    };

    let body_len = u16::try_from(body.len()).map_err(|_| Error::CorruptFrame)?;
    let mut sha1 = Sha1::new();
    sha1.update(&[0x99]);
    sha1.update(&body_len.to_be_bytes());
    sha1.update(body);
    let fingerprint = sha1.finalize();
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fingerprint[12..20]);

    Ok(PublicKey {
        fingerprint,
        key_id,
        created_unix_s,
        material,
    })
}

#[allow(clippy::type_complexity)]
fn parse_subpackets(
    raw: &[u8],
    hashed: bool,
) -> Result<(Option<u64>, Option<u64>, Option<[u8; 20]>, Option<[u8; 8]>)> {
    let mut created = None;
    let mut expire = None;
    let mut fp = None;
    let mut key_id = None;
    let mut i = 0usize;
    while i < raw.len() {
        let l0 = raw[i];
        let (len, hdr) = if l0 < 192 {
            (l0 as usize, 1usize)
        } else if l0 < 255 {
            if i + 2 > raw.len() {
                return Err(Error::CorruptFrame);
            }
            (
                (((l0 as usize) - 192) << 8) + (raw[i + 1] as usize) + 192,
                2,
            )
        } else {
            if i + 5 > raw.len() {
                return Err(Error::CorruptFrame);
            }
            (
                u32::from_be_bytes([raw[i + 1], raw[i + 2], raw[i + 3], raw[i + 4]]) as usize,
                5,
            )
        };
        let sub_end = i
            .checked_add(hdr)
            .and_then(|v| v.checked_add(len))
            .ok_or(Error::CorruptFrame)?;
        if len == 0 || sub_end > raw.len() {
            return Err(Error::CorruptFrame);
        }
        let raw_type = raw[i + hdr];
        let critical = (raw_type & 0x80) != 0;
        let stype = raw_type & 0x7F;
        let payload = &raw[i + hdr + 1..sub_end];
        match stype {
            2 => {
                if payload.len() != 4 {
                    return Err(Error::CorruptFrame);
                }
                if hashed {
                    created = Some(u64::from(u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ])));
                }
            }
            3 => {
                if payload.len() != 4 {
                    return Err(Error::CorruptFrame);
                }
                if hashed {
                    expire = Some(u64::from(u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ])));
                }
            }
            16 => {
                if payload.len() != 8 {
                    return Err(Error::CorruptFrame);
                }
                let mut id = [0u8; 8];
                id.copy_from_slice(payload);
                key_id = Some(id);
            }
            33 => {
                if payload.len() != 21 || payload[0] != 4 {
                    return Err(Error::CorruptFrame);
                }
                let mut f = [0u8; 20];
                f.copy_from_slice(&payload[1..21]);
                fp = Some(f);
            }
            // Known harmless standard subpackets (key flags, preferred algos, etc.) allowed if non-critical;
            // RFC 4880 §5.2.3.1: unknown critical subpackets MUST be rejected.
            _ if critical => return Err(Error::CorruptFrame),
            _ => {}
        }
        i = sub_end;
    }
    Ok((created, expire, fp, key_id))
}

fn compute_v4_sig_digest(data: &[u8], sig: &SignaturePacket) -> Vec<u8> {
    let hlen = sig.hashed_subpackets.len();
    let header = [
        4u8,
        sig.sig_type,
        sig.pk_algo,
        sig.hash_algo as u8,
        (hlen >> 8) as u8,
        (hlen & 0xFF) as u8,
    ];
    let trailer_len = (6u32).wrapping_add(hlen as u32);
    let mut trailer = [0u8; 6];
    trailer[0] = 0x04;
    trailer[1] = 0xFF;
    trailer[2..6].copy_from_slice(&trailer_len.to_be_bytes());
    match sig.hash_algo {
        HashAlgo::Sha256 => {
            let mut h = Sha256::new();
            h.update(data);
            h.update(&header);
            h.update(&sig.hashed_subpackets);
            h.update(&trailer);
            h.finalize().to_vec()
        }
        HashAlgo::Sha512 => {
            let mut h = Sha512::new();
            h.update(data);
            h.update(&header);
            h.update(&sig.hashed_subpackets);
            h.update(&trailer);
            h.finalize().to_vec()
        }
    }
}

// ---------------------------------------------------------------------------
// FIPS 180-4 SHA-1 (ONLY for RFC 4880 v4 public-key fingerprint indexing)
// ---------------------------------------------------------------------------

struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha1 {
    const fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&input[..64]);
            self.compress(&blk);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 20] {
        let bits = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let pad = if self.buf_len <= 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        self.update(&vec![0u8; pad]);
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 20];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, blk: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
}

// ---------------------------------------------------------------------------
// FIPS 180-4 SHA-512
// ---------------------------------------------------------------------------

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Streaming FIPS 180-4 SHA-512 hasher.
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Sha512 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            buf: [0; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 128 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while input.len() >= 128 {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&input[..128]);
            self.compress(&blk);
            input = &input[128..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bits = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let pad = if self.buf_len <= 112 {
            112 - self.buf_len
        } else {
            240 - self.buf_len
        };
        self.update(&vec![0u8; pad]);
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 64];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, blk: &[u8; 128]) {
        let mut w = [0u64; 80];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let o = i * 8;
            *slot = u64::from_be_bytes([
                blk[o],
                blk[o + 1],
                blk[o + 2],
                blk[o + 3],
                blk[o + 4],
                blk[o + 5],
                blk[o + 6],
                blk[o + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Ed25519 Verification (RFC 8032)
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    // d = -121665 / 121666 mod (2^255 - 19)
    const D: Self = Self([
        0x00034dca135978a3,
        0x0001a8283b156ebd,
        0x0005e7a26001c029,
        0x000739c663a03cbb,
        0x00052036cee2b6ff,
    ]);
    // sqrt(-1) = 2^((p - 1) / 4) mod p
    const SQRT_M1: Self = Self([
        0x00061b274a0ea0b0,
        0x0000d5a5fc8f189d,
        0x0007ef5e9cbd0c60,
        0x00078595a6804c9e,
        0x0002b8324804fc1d,
    ]);

    fn from_bytes_canonical(b: &[u8; 32]) -> Option<Self> {
        let mut copy = *b;
        copy[31] &= 0x7F;
        let fe = Self([
            u64::from_le_bytes(copy[0..8].try_into().ok()?) & MASK51,
            (u64::from_le_bytes(copy[6..14].try_into().ok()?) >> 3) & MASK51,
            (u64::from_le_bytes(copy[12..20].try_into().ok()?) >> 6) & MASK51,
            (u64::from_le_bytes(copy[19..27].try_into().ok()?) >> 1) & MASK51,
            (u64::from_le_bytes(copy[24..32].try_into().ok()?) >> 12) & MASK51,
        ]);
        // Reject non-canonical encodings >= 2^255 - 19.
        if fe.to_bytes() != copy {
            return None;
        }
        Some(fe)
    }

    fn reduce(mut l: [u128; 5]) -> Self {
        for _ in 0..2 {
            for i in 0..4 {
                let c = l[i] >> 51;
                l[i] &= MASK51 as u128;
                l[i + 1] += c;
            }
            let c4 = l[4] >> 51;
            l[4] &= MASK51 as u128;
            l[0] += c4 * 19;
        }
        Self(l.map(|v| v as u64))
    }

    fn add(self, o: Self) -> Self {
        Self::reduce([
            u128::from(self.0[0]) + u128::from(o.0[0]),
            u128::from(self.0[1]) + u128::from(o.0[1]),
            u128::from(self.0[2]) + u128::from(o.0[2]),
            u128::from(self.0[3]) + u128::from(o.0[3]),
            u128::from(self.0[4]) + u128::from(o.0[4]),
        ])
    }

    fn sub(self, o: Self) -> Self {
        // Add 2*p before subtracting so each limb stays strictly non-negative.
        const TWO_P: [u64; 5] = [
            0x000fffffffffffda,
            0x000ffffffffffffe,
            0x000ffffffffffffe,
            0x000ffffffffffffe,
            0x000ffffffffffffe,
        ];
        Self::reduce([
            u128::from(self.0[0]) + u128::from(TWO_P[0]) - u128::from(o.0[0]),
            u128::from(self.0[1]) + u128::from(TWO_P[1]) - u128::from(o.0[1]),
            u128::from(self.0[2]) + u128::from(TWO_P[2]) - u128::from(o.0[2]),
            u128::from(self.0[3]) + u128::from(TWO_P[3]) - u128::from(o.0[3]),
            u128::from(self.0[4]) + u128::from(TWO_P[4]) - u128::from(o.0[4]),
        ])
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, o: Self) -> Self {
        let a = self.0.map(u128::from);
        let b = o.0.map(u128::from);
        let b19 = [b[0], b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19];
        Self::reduce([
            a[0] * b[0] + a[1] * b19[4] + a[2] * b19[3] + a[3] * b19[2] + a[4] * b19[1],
            a[0] * b[1] + a[1] * b[0] + a[2] * b19[4] + a[3] * b19[3] + a[4] * b19[2],
            a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b19[4] + a[4] * b19[3],
            a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b19[4],
            a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0],
        ])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow2k(mut self, k: u32) -> Self {
        for _ in 0..k {
            self = self.sq();
        }
        self
    }

    fn pow22523(self) -> Self {
        let t0 = self.sq();
        let t1 = self.mul(t0.pow2k(2));
        let t0 = t1.mul(t0.mul(t1).sq());
        let t0 = t0.pow2k(5).mul(t0);
        let t1 = t0.pow2k(10).mul(t0);
        let t0 = t1.pow2k(20).mul(t1).pow2k(10).mul(t0);
        let t1 = t0.pow2k(50).mul(t0);
        let t0 = t1.pow2k(100).mul(t1).pow2k(50).mul(t0);
        t0.pow2k(2).mul(self)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce(self.0.map(u128::from)).0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        for i in 0..4 {
            let c = h[i] >> 51;
            h[i] &= MASK51;
            h[i + 1] += c;
        }
        h[4] &= MASK51;
        let mut out = [0u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn is_negative(self) -> bool {
        (self.to_bytes()[0] & 1) == 1
    }

    fn eq_mod_p(self, o: Self) -> bool {
        self.to_bytes() == o.to_bytes()
    }
}

#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn basepoint() -> Self {
        let mut y_bytes = [0u8; 32];
        // y = 4/5 mod p
        y_bytes.copy_from_slice(&[
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ]);
        Self::decompress(&y_bytes).expect("Ed25519 basepoint")
    }

    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) == 1;
        let y = Fe::from_bytes_canonical(bytes)?;
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::D.mul(y2).add(Fe::ONE);
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());
        let check = v.mul(x.sq());
        if !check.eq_mod_p(u) {
            if check.eq_mod_p(u.neg()) {
                x = x.mul(Fe::SQRT_M1);
            } else {
                return None;
            }
        }
        if x.eq_mod_p(Fe::ZERO) && sign {
            return None;
        }
        if x.is_negative() != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    fn add(self, o: Self) -> Self {
        let a = self.y.sub(self.x).mul(o.y.sub(o.x));
        let b = self.y.add(self.x).mul(o.y.add(o.x));
        let c = self.t.mul(Fe::D).mul(o.t);
        let c = c.add(c);
        let d = self.z.mul(o.z);
        let d = d.add(d);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut cur = self;
        for &byte in scalar_le {
            for bit in 0..8 {
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.add(cur);
                }
                cur = cur.add(cur);
            }
        }
        acc
    }

    fn eq_projective(self, o: Self) -> bool {
        self.x.mul(o.z).eq_mod_p(o.x.mul(self.z)) && self.y.mul(o.z).eq_mod_p(o.y.mul(self.z))
    }
}

/// RFC 8032 Ed25519 signature verification (strict canonical `S < L` and point decoding).
pub fn verify_ed25519(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    const L_BE: [u8; 32] = [
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5,
        0xd3, 0xed,
    ];
    let r_bytes: [u8; 32] = match sig[0..32].try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let s_le: [u8; 32] = match sig[32..64].try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let mut s_be = s_le;
    s_be.reverse();
    if s_be >= L_BE {
        return false;
    }

    let Some(a_pt) = ExtPoint::decompress(pk) else {
        return false;
    };
    // Reject identity / small-order public keys ([8]A == IDENTITY).
    let a2 = a_pt.add(a_pt);
    let a4 = a2.add(a2);
    let a8 = a4.add(a4);
    if a8.eq_projective(ExtPoint::IDENTITY) {
        return false;
    }
    let Some(r_pt) = ExtPoint::decompress(&r_bytes) else {
        return false;
    };

    let mut h = Sha512::new();
    h.update(&r_bytes);
    h.update(pk);
    h.update(msg);
    let mut k_be = h.finalize();
    k_be.reverse();
    let k_mod_l = BigUint::from_be_bytes(&k_be).rem(&BigUint::from_be_bytes(&L_BE));
    let mut k_le = [0u8; 32];
    let k_bytes = k_mod_l.to_be_bytes_padded(32);
    for (i, &b) in k_bytes.iter().rev().enumerate() {
        k_le[i] = b;
    }

    let lhs = ExtPoint::basepoint().scalar_mul(&s_le);
    let rhs = r_pt.add(a_pt.scalar_mul(&k_le));
    lhs.eq_projective(rhs)
}

// ---------------------------------------------------------------------------
// Pure-Rust BigUint & RSA PKCS#1 v1.5 Verification (RFC 8017)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint(Vec<u64>); // little-endian base-2^64 limbs, normalized (no trailing zero limbs)

impl BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        let mut i = bytes.len();
        while i > 0 {
            let start = i.saturating_sub(8);
            let mut buf = [0u8; 8];
            let len = i - start;
            buf[8 - len..].copy_from_slice(&bytes[start..i]);
            limbs.push(u64::from_be_bytes(buf));
            i = start;
        }
        let mut n = Self(limbs);
        n.normalize();
        n
    }

    fn to_be_bytes_padded(&self, out_len: usize) -> Vec<u8> {
        let mut out = vec![0u8; out_len];
        for (idx, &limb) in self.0.iter().enumerate() {
            let bytes = limb.to_be_bytes();
            for (b_i, &b) in bytes.iter().rev().enumerate() {
                let pos = idx * 8 + b_i;
                if pos < out_len {
                    out[out_len - 1 - pos] = b;
                }
            }
        }
        out
    }

    fn normalize(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn bit_len(&self) -> usize {
        self.0.last().map_or(0, |&top| {
            (self.0.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
        })
    }

    fn get_bit(&self, bit: usize) -> bool {
        let limb = bit / 64;
        limb < self.0.len() && ((self.0[limb] >> (bit % 64)) & 1) == 1
    }

    fn cmp_val(&self, o: &Self) -> std::cmp::Ordering {
        self.0.len().cmp(&o.0.len()).then_with(|| {
            for (a, b) in self.0.iter().rev().zip(o.0.iter().rev()) {
                let c = a.cmp(b);
                if c != std::cmp::Ordering::Equal {
                    return c;
                }
            }
            std::cmp::Ordering::Equal
        })
    }

    fn sub_in_place(&mut self, o: &Self) {
        let mut borrow = 0u128;
        for i in 0..self.0.len() {
            let a = u128::from(self.0[i]);
            let b = u128::from(*o.0.get(i).unwrap_or(&0)) + borrow;
            if a >= b {
                self.0[i] = (a - b) as u64;
                borrow = 0;
            } else {
                self.0[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        self.normalize();
    }

    fn shl_bits(&self, shift: usize) -> Self {
        if self.0.is_empty() || shift == 0 {
            return self.clone();
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = vec![0u64; self.0.len() + word_shift + usize::from(bit_shift > 0)];
        if bit_shift == 0 {
            out[word_shift..word_shift + self.0.len()].copy_from_slice(&self.0);
        } else {
            let mut carry = 0u64;
            for (i, &w) in self.0.iter().enumerate() {
                out[word_shift + i] = (w << bit_shift) | carry;
                carry = w >> (64 - bit_shift);
            }
            out[word_shift + self.0.len()] = carry;
        }
        let mut r = Self(out);
        r.normalize();
        r
    }

    fn mul(&self, o: &Self) -> Self {
        if self.0.is_empty() || o.0.is_empty() {
            return Self(Vec::new());
        }
        let mut out = vec![0u64; self.0.len() + o.0.len()];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in o.0.iter().enumerate() {
                let prod = u128::from(a) * u128::from(b) + u128::from(out[i + j]) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + o.0.len()] = (u128::from(out[i + o.0.len()]) + carry) as u64;
        }
        let mut r = Self(out);
        r.normalize();
        r
    }

    fn rem(&self, modulus: &Self) -> Self {
        let mut r = self.clone();
        let m_bits = modulus.bit_len();
        if m_bits == 0 {
            return Self(Vec::new());
        }
        while r.cmp_val(modulus) != std::cmp::Ordering::Less {
            let shift = r.bit_len().saturating_sub(m_bits);
            let shifted = modulus.shl_bits(shift);
            if r.cmp_val(&shifted) != std::cmp::Ordering::Less {
                r.sub_in_place(&shifted);
            } else if shift > 0 {
                let shifted_down = modulus.shl_bits(shift - 1);
                r.sub_in_place(&shifted_down);
            }
        }
        r
    }

    fn modpow(&self, exp: &Self, modulus: &Self) -> Self {
        let mut result = Self(vec![1]);
        let mut base = self.rem(modulus);
        for bit in 0..exp.bit_len() {
            if exp.get_bit(bit) {
                result = result.mul(&base).rem(modulus);
            }
            base = base.mul(&base).rem(modulus);
        }
        result
    }
}

/// RFC 8017 RSA PKCS#1 v1.5 signature verification (`2048 <= n <= 8192` bits, SHA-256 / SHA-512).
pub fn verify_rsa_pkcs1v15(
    n_bytes: &[u8],
    e_bytes: &[u8],
    sig_bytes: &[u8],
    hash_algo: HashAlgo,
    digest: &[u8],
) -> bool {
    let expected_digest_len = match hash_algo {
        HashAlgo::Sha256 => 32,
        HashAlgo::Sha512 => 64,
    };
    if digest.len() != expected_digest_len {
        return false;
    }
    let n = BigUint::from_be_bytes(n_bytes);
    let e = BigUint::from_be_bytes(e_bytes);
    let s = BigUint::from_be_bytes(sig_bytes);
    let n_bits = n.bit_len();
    let e_bits = e.bit_len();
    let k = n_bits.div_ceil(8);
    if !(2048..=8192).contains(&n_bits) || (n.0.first().copied().unwrap_or(0) & 1) == 0 {
        return false;
    }
    if !(2..=64).contains(&e_bits) || (e.0[0] < 3 && e.0.len() == 1) || (e.0[0] & 1) == 0 {
        return false;
    }
    if s.cmp_val(&n) != std::cmp::Ordering::Less {
        return false;
    }

    let em = s.modpow(&e, &n).to_be_bytes_padded(k);
    let prefix: &[u8] = match hash_algo {
        HashAlgo::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        HashAlgo::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
    };
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 || em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let ps_end = k - t_len - 1;
    if ps_end < 10 || !em[2..ps_end].iter().all(|&b| b == 0xFF) || em[ps_end] != 0x00 {
        return false;
    }
    &em[ps_end + 1..ps_end + 1 + prefix.len()] == prefix && &em[k - digest.len()..] == digest
}

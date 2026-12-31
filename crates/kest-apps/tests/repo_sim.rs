//! Tier 1 Deterministic Simulation & Cryptographic Tests for `kest-apps` OpenPGP v4 verifier
//! and signed Arch Linux repository index client (`pgp` + `repo`).

use std::path::Path;

use kest_apps::pgp::{
    HashAlgo, Keyring, Sha512, encode_ed25519_public_key_packet, parse_signature_packet,
    verify_ed25519, verify_rsa_pkcs1v15,
};
use kest_apps::repo::{
    DEFAULT_INDEX_MAX_AGE_S, MemoryTransport, RepoCache, RepoSource, RepoVerifyPolicy,
    build_ustar_archive, decode_base64, decode_repo_index, encode_repo_index, parse_arch_db_tar,
    parse_arch_desc, search_packages, verify_repo_db,
};
use kest_pal::{Clock, SimPal, Storage};
use kest_proto::Error;
use kest_store::sha256;

fn from_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 2, 0);
    (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 2]).unwrap(), 16).unwrap())
        .collect()
}

fn to_base64(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
        out.push(TBL[(n & 63) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(TBL[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal RFC 8032 Ed25519 test-only signer for dynamic OpenPGP v4 test vectors
// ---------------------------------------------------------------------------

mod test_ed25519 {
    use kest_apps::pgp::Sha512;

    const MASK51: u64 = (1u64 << 51) - 1;
    const L_BE: [u8; 32] = [
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5,
        0xd3, 0xed,
    ];

    #[derive(Clone, Copy)]
    struct Fe([u64; 5]);

    impl Fe {
        const ZERO: Self = Self([0; 5]);
        const ONE: Self = Self([1, 0, 0, 0, 0]);
        const D: Self = Self([
            0x00034dca135978a3,
            0x0001a8283b156ebd,
            0x0005e7a26001c029,
            0x000739c663a03cbb,
            0x00052036cee2b6ff,
        ]);
        const BX: Self = Self([
            0x00062d608f25d51a,
            0x000412a4b4f6592a,
            0x00075b7171a4b31d,
            0x0001ff60527118fe,
            0x000216936d3cd6e5,
        ]);
        const BY: Self = Self([
            0x0006666666666658,
            0x0004cccccccccccc,
            0x0001999999999999,
            0x0003333333333333,
            0x0006666666666666,
        ]);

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

        fn invert(self) -> Self {
            // a^(p-2) mod p
            let mut res = Self::ONE;
            let mut base = self;
            let mut p_minus_2 = [0xFFu8; 32];
            p_minus_2[0] = 0xEB;
            p_minus_2[31] = 0x7F;
            for byte in p_minus_2 {
                for bit in 0..8 {
                    if ((byte >> bit) & 1) == 1 {
                        res = res.mul(base);
                    }
                    base = base.mul(base);
                }
            }
            res
        }

        fn to_bytes(self) -> [u8; 32] {
            let mut h = Self::reduce(self.0.map(u128::from)).0;
            let mut q = (h[0] + 19) >> 51;
            for &limb in h.iter().skip(1) {
                q = (limb + q) >> 51;
            }
            h[0] += 19 * q;
            for i in 0..4 {
                let c = h[i] >> 51;
                h[i] &= MASK51;
                h[i + 1] += c;
            }
            h[4] &= MASK51;
            let mut out = [0u8; 32];
            out[0..8].copy_from_slice(&(h[0] | (h[1] << 51)).to_le_bytes());
            out[8..16].copy_from_slice(&((h[1] >> 13) | (h[2] << 38)).to_le_bytes());
            out[16..24].copy_from_slice(&((h[2] >> 26) | (h[3] << 25)).to_le_bytes());
            out[24..32].copy_from_slice(&((h[3] >> 39) | (h[4] << 12)).to_le_bytes());
            out
        }
    }

    #[derive(Clone, Copy)]
    struct Pt {
        x: Fe,
        y: Fe,
        z: Fe,
        t: Fe,
    }

    impl Pt {
        const ID: Self = Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        };
        fn base() -> Self {
            Self {
                x: Fe::BX,
                y: Fe::BY,
                z: Fe::ONE,
                t: Fe::BX.mul(Fe::BY),
            }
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
        fn mul_scalar(self, s_le: &[u8; 32]) -> Self {
            let mut acc = Self::ID;
            let mut cur = self;
            for &byte in s_le {
                for bit in 0..8 {
                    if ((byte >> bit) & 1) == 1 {
                        acc = acc.add(cur);
                    }
                    cur = cur.add(cur);
                }
            }
            acc
        }
        fn compress(self) -> [u8; 32] {
            let zi = self.z.invert();
            let x = self.x.mul(zi);
            let y = self.y.mul(zi);
            let mut out = y.to_bytes();
            out[31] |= (x.to_bytes()[0] & 1) << 7;
            out
        }
    }

    fn mod_l_le(mut val_le: Vec<u8>) -> [u8; 32] {
        // Big-endian shift-subtract reduction mod L.
        val_le.reverse();
        let l = L_BE;
        let cmp = |a: &[u8], b: &[u8]| -> std::cmp::Ordering {
            let sa = a.iter().position(|&x| x != 0).unwrap_or(a.len());
            let sb = b.iter().position(|&x| x != 0).unwrap_or(b.len());
            let (aa, bb) = (&a[sa..], &b[sb..]);
            aa.len().cmp(&bb.len()).then_with(|| aa.cmp(bb))
        };
        let bit_len = |a: &[u8]| -> usize {
            if let Some(i) = a.iter().position(|&x| x != 0) {
                (a.len() - 1 - i) * 8 + (8 - a[i].leading_zeros() as usize)
            } else {
                0
            }
        };
        let l_bits = bit_len(&l);
        while cmp(&val_le, &l) != std::cmp::Ordering::Less {
            let shift = bit_len(&val_le).saturating_sub(l_bits);
            let try_shift = |sh: usize| -> Vec<u8> {
                let mut out = vec![0u8; val_le.len()];
                let byte_sh = sh / 8;
                let bit_sh = sh % 8;
                for i in 0..32 {
                    let src_idx = 31 - i;
                    let dst_from_end = i + byte_sh;
                    if dst_from_end < out.len() {
                        let d = out.len() - 1 - dst_from_end;
                        out[d] |= l[src_idx] << bit_sh;
                        if bit_sh > 0 && d > 0 {
                            out[d - 1] |= l[src_idx] >> (8 - bit_sh);
                        }
                    }
                }
                out
            };
            let mut sub = try_shift(shift);
            if cmp(&val_le, &sub) == std::cmp::Ordering::Less {
                sub = try_shift(shift - 1);
            }
            let mut borrow = 0i16;
            for i in (0..val_le.len()).rev() {
                let diff = (val_le[i] as i16) - (sub[i] as i16) - borrow;
                if diff < 0 {
                    val_le[i] = (diff + 256) as u8;
                    borrow = 1;
                } else {
                    val_le[i] = diff as u8;
                    borrow = 0;
                }
            }
        }
        let mut out = [0u8; 32];
        let start = val_le.len().saturating_sub(32);
        let slice = &val_le[start..];
        out[32 - slice.len()..].copy_from_slice(slice);
        out.reverse();
        out
    }

    fn mul_add_mod_l(r_le: &[u8; 32], k_le: &[u8; 32], a_le: &[u8; 32]) -> [u8; 32] {
        let mut prod = vec![0u8; 65];
        for i in 0..32 {
            let mut carry = 0u32;
            for j in 0..32 {
                let v = (k_le[i] as u32) * (a_le[j] as u32) + (prod[i + j] as u32) + carry;
                prod[i + j] = (v & 0xFF) as u8;
                carry = v >> 8;
            }
            prod[i + 32] = ((prod[i + 32] as u32) + carry) as u8;
        }
        let mut carry = 0u32;
        for i in 0..32 {
            let v = (prod[i] as u32) + (r_le[i] as u32) + carry;
            prod[i] = (v & 0xFF) as u8;
            carry = v >> 8;
        }
        let mut idx = 32;
        while carry > 0 && idx < prod.len() {
            let v = (prod[idx] as u32) + carry;
            prod[idx] = (v & 0xFF) as u8;
            carry = v >> 8;
            idx += 1;
        }
        mod_l_le(prod)
    }

    pub fn keypair(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let mut h = Sha512::new();
        h.update(seed);
        let digest = h.finalize();
        let mut a = [0u8; 32];
        a.copy_from_slice(&digest[0..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&digest[32..64]);
        let pk = Pt::base().mul_scalar(&a).compress();
        (pk, a, prefix)
    }

    pub fn sign(seed: &[u8; 32], msg: &[u8]) -> ([u8; 32], [u8; 64]) {
        let (pk, a, prefix) = keypair(seed);
        let mut hr = Sha512::new();
        hr.update(&prefix);
        hr.update(msg);
        let r_le = mod_l_le(hr.finalize().to_vec());
        let r_pt = Pt::base().mul_scalar(&r_le).compress();

        let mut hk = Sha512::new();
        hk.update(&r_pt);
        hk.update(&pk);
        hk.update(msg);
        let k_le = mod_l_le(hk.finalize().to_vec());
        let s_le = mul_add_mod_l(&r_le, &k_le, &a);

        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&r_pt);
        sig[32..64].copy_from_slice(&s_le);
        (pk, sig)
    }
}

fn encode_mpi(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let slice = &bytes[start..];
    let bits = if slice.is_empty() {
        0u16
    } else {
        ((slice.len() - 1) * 8 + (8 - slice[0].leading_zeros() as usize)) as u16
    };
    let mut out = Vec::with_capacity(2 + slice.len());
    out.extend_from_slice(&bits.to_be_bytes());
    out.extend_from_slice(slice);
    out
}

fn sign_openpgp_v4_sig(
    seed: &[u8; 32],
    sig_type: u8,
    key_created: u32,
    sig_created: u32,
    expire_delta: Option<u32>,
    data: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (pk, _, _) = test_ed25519::keypair(seed);
    let key_pkt = encode_ed25519_public_key_packet(&pk, key_created);

    let mut hashed = Vec::new();
    hashed.push(5);
    hashed.push(2);
    hashed.extend_from_slice(&sig_created.to_be_bytes());
    if let Some(d) = expire_delta {
        hashed.push(5);
        hashed.push(3);
        hashed.extend_from_slice(&d.to_be_bytes());
    }
    let fp20 = sha1_v4_fp(&key_pkt[2..]);
    hashed.push(22);
    hashed.push(33);
    hashed.push(4);
    hashed.extend_from_slice(&fp20);

    let header = [
        4u8,
        sig_type,
        22,
        HashAlgo::Sha512 as u8,
        (hashed.len() >> 8) as u8,
        (hashed.len() & 0xFF) as u8,
    ];
    let mut trailer = [0u8; 6];
    trailer[0] = 0x04;
    trailer[1] = 0xFF;
    trailer[2..6].copy_from_slice(&(6u32 + hashed.len() as u32).to_be_bytes());

    let mut h = Sha512::new();
    h.update(data);
    h.update(&header);
    h.update(&hashed);
    h.update(&trailer);
    let digest = h.finalize();

    let (_, sig64) = test_ed25519::sign(seed, &digest);
    let mut body = Vec::new();
    body.extend_from_slice(&header);
    body.extend_from_slice(&hashed);
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&digest[0..2]);
    body.extend_from_slice(&encode_mpi(&sig64[0..32]));
    body.extend_from_slice(&encode_mpi(&sig64[32..64]));

    let mut pkt = Vec::with_capacity(body.len() + 2);
    pkt.push(0xC0 | 2);
    pkt.push(body.len() as u8);
    pkt.extend_from_slice(&body);
    (key_pkt, pkt)
}

fn sign_openpgp_v4_ed25519(
    seed: &[u8; 32],
    key_created: u32,
    sig_created: u32,
    expire_delta: Option<u32>,
    data: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    sign_openpgp_v4_sig(seed, 0x00, key_created, sig_created, expire_delta, data)
}

fn sha1_v4_fp(key_body: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut data = Vec::with_capacity(3 + key_body.len());
    data.push(0x99);
    data.extend_from_slice(&(key_body.len() as u16).to_be_bytes());
    data.extend_from_slice(key_body);
    let bit_len = (data.len() as u64) * 8;
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for blk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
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
        for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (i, w) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn make_desc(name: &str, ver: &str, desc: &str, pgpsig_b64: &str) -> String {
    format!(
        "%FILENAME%\n{name}-{ver}-x86_64.pkg.tar.zst\n\n\
         %NAME%\n{name}\n\n\
         %BASE%\n{name}\n\n\
         %VERSION%\n{ver}\n\n\
         %DESC%\n{desc}\n\n\
         %CSIZE%\n12345\n\n\
         %ISIZE%\n54321\n\n\
         %SHA256SUM%\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\n\
         %PGPSIG%\n{pgpsig_b64}\n\n\
         %ARCH%\nx86_64\n\n\
         %BUILDDATE%\n1700000000\n\n\
         %DEPENDS%\nglibc\n\n\
         %PROVIDES%\n{name}-tool\n"
    )
}

#[test]
fn rfc8032_ed25519_official_vectors_and_malleability_rejection() {
    // RFC 8032 Section 7.1 TEST 1 (empty message)
    let pk1: [u8; 32] =
        from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
    let sig1: [u8; 64] = from_hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )
    .try_into()
    .unwrap();
    assert!(verify_ed25519(&pk1, b"", &sig1));
    assert!(!verify_ed25519(&pk1, b"x", &sig1));
    let mut bad_sig = sig1;
    bad_sig[0] ^= 1;
    assert!(!verify_ed25519(&pk1, b"", &bad_sig));

    // Reject non-canonical S >= L
    let mut non_canon = sig1;
    non_canon[63] = 0xFF;
    assert!(!verify_ed25519(&pk1, b"", &non_canon));

    // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
    let pk2: [u8; 32] =
        from_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
            .try_into()
            .unwrap();
    let sig2: [u8; 64] = from_hex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .try_into()
    .unwrap();
    assert!(verify_ed25519(&pk2, &[0x72], &sig2));

    // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
    let pk3: [u8; 32] =
        from_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
            .try_into()
            .unwrap();
    let sig3: [u8; 64] = from_hex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    )
    .try_into()
    .unwrap();
    assert!(verify_ed25519(&pk3, &[0xaf, 0x82], &sig3));
}

#[test]
fn real_arch_linux_ed25519_and_rsa4096_package_signatures_verify_if_cached() {
    let keyring_path = Path::new("/usr/share/pacman/keyrings/archlinux.gpg");
    let home = std::env::var("HOME").unwrap_or_default();
    let cache_dir = Path::new(&home).join(".cache/kest/packages");
    if !keyring_path.is_file() {
        return;
    }
    let kr_bytes = std::fs::read(keyring_path).unwrap();
    let kr = Keyring::from_openpgp_bytes(&kr_bytes).unwrap();
    assert!(
        kr.len() >= 50,
        "expected real Arch keyring keys, got {}",
        kr.len()
    );

    // Real Arch Ed25519 signature (diffutils)
    let ed_pkg = cache_dir.join("diffutils-3.12-2-x86_64.pkg.tar.zst");
    let ed_sig = cache_dir.join("diffutils-3.12-2-x86_64.pkg.tar.zst.sig");
    if ed_pkg.is_file() && ed_sig.is_file() {
        let mut data = std::fs::read(&ed_pkg).unwrap();
        let sig = std::fs::read(&ed_sig).unwrap();
        let verified = kr
            .verify_detached(&data, &sig, 0)
            .expect("real Arch Ed25519 pkg sig");
        assert_eq!(verified.hash_algo, HashAlgo::Sha512);
        data[0] ^= 0x80;
        assert_eq!(
            kr.verify_detached(&data, &sig, 0),
            Err(Error::PermissionDenied)
        );
    }

    // Real Arch RSA-4096 signature (jq)
    let rsa_pkg = cache_dir.join("jq-1.8.2-1-x86_64.pkg.tar.zst");
    let rsa_sig = cache_dir.join("jq-1.8.2-1-x86_64.pkg.tar.zst.sig");
    if rsa_pkg.is_file() && rsa_sig.is_file() {
        let mut data = std::fs::read(&rsa_pkg).unwrap();
        let sig = std::fs::read(&rsa_sig).unwrap();
        let verified = kr
            .verify_detached(&data, &sig, 0)
            .expect("real Arch RSA-4096 pkg sig");
        assert_eq!(verified.hash_algo, HashAlgo::Sha512);
        data[0] ^= 0x01;
        assert_eq!(
            kr.verify_detached(&data, &sig, 0),
            Err(Error::PermissionDenied)
        );
    }
}

#[test]
fn sim_repo_sync_valid_tampered_expired_revoked_offline_and_power_cut() {
    let mut pal = SimPal::new(82);
    let now_s = pal.now_wall_ns() / 1_000_000_000;
    let seed = [0x42u8; 32];
    let other_seed = [0x99u8; 32];

    let (key_pkt, pkg_sig) = sign_openpgp_v4_ed25519(
        &seed,
        (now_s - 1000) as u32,
        (now_s - 100) as u32,
        Some(86_400),
        b"pkg-bytes",
    );
    let sig_b64 = to_base64(&pkg_sig);
    let parsed_sig = parse_signature_packet(&pkg_sig).unwrap();
    assert_eq!(parsed_sig.pk_algo, 22);

    let d1 = make_desc(
        "ripgrep",
        "14.1.1-1",
        "Fast line-oriented regex search tool",
        &sig_b64,
    );
    let d2 = make_desc("jq", "1.8.2-1", "Command-line JSON processor", &sig_b64);
    let d3 = make_desc(
        "jq-extras",
        "0.1.0-1",
        "Helper scripts for json workflows",
        &sig_b64,
    );
    let db_tar = build_ustar_archive(&[
        ("ripgrep-14.1.1-1/desc", d1.as_bytes()),
        ("jq-1.8.2-1/desc", d2.as_bytes()),
        ("jq-extras-0.1.0-1/desc", d3.as_bytes()),
    ]);

    let (_, db_sig) = sign_openpgp_v4_ed25519(
        &seed,
        (now_s - 1000) as u32,
        (now_s - 10) as u32,
        Some(86_400),
        &db_tar,
    );
    let keyring = Keyring::from_openpgp_bytes(&key_pkt).unwrap();
    assert_eq!(keyring.len(), 1);

    let src = RepoSource::signed_custom(
        "extra",
        "https://mirror.example/extra/os/x86_64/extra.db",
        "https://mirror.example/extra/os/x86_64/extra.db.sig",
    )
    .unwrap();
    let mut transport = MemoryTransport::new();
    transport.insert(&src.db_url, db_tar.clone());
    transport.insert(src.sig_url.as_ref().unwrap(), db_sig.clone());

    let cache = RepoCache::new("/data/store");
    let synced = cache
        .sync(
            &mut pal,
            &mut transport,
            &keyring,
            &src,
            DEFAULT_INDEX_MAX_AGE_S,
        )
        .unwrap();
    assert!(synced.db_signed);
    assert_eq!(synced.packages.len(), 3);

    // Search ranking: exact name > prefix > substring > description
    let idx_list = [synced.clone()];
    let hits = search_packages(&idx_list, "jq");
    assert_eq!(
        hits.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        vec!["jq", "jq-extras"]
    );
    let desc_hits = search_packages(&idx_list, "regex");
    assert_eq!(desc_hits.len(), 1);
    assert_eq!(desc_hits[0].name, "ripgrep");

    // Offline cache load succeeds while fresh, fails TimedOut when expired, succeeds with allow_stale
    transport.set_offline(true);
    let loaded = cache.load(&pal, "extra", false).unwrap();
    assert_eq!(loaded, synced);

    pal.sleep_ns((DEFAULT_INDEX_MAX_AGE_S + 10) * 1_000_000_000);
    assert_eq!(cache.load(&pal, "extra", false), Err(Error::TimedOut));
    let stale = cache.load(&pal, "extra", true).unwrap();
    assert_eq!(stale.packages.len(), 3);

    // Power cut preserves durable verified cache
    pal.power_cut();
    assert_eq!(cache.load(&pal, "extra", true).unwrap().packages.len(), 3);

    // Tampered cache file is rejected with CorruptFrame
    let idx_path = cache.index_path("extra").unwrap();
    let mut raw_idx = pal.read_file(&idx_path).unwrap();
    raw_idx[12] ^= 0xFF;
    pal.write_atomic(&idx_path, &raw_idx).unwrap();
    assert_eq!(cache.load(&pal, "extra", true), Err(Error::CorruptFrame));

    let strict = RepoVerifyPolicy {
        require_db_sig: true,
        now_unix_s: now_s,
        max_age_s: 3600,
    };
    let unsigned_pol = RepoVerifyPolicy {
        require_db_sig: false,
        ..strict
    };

    // Tampered DB bytes rejected cryptographically
    let mut bad_tar = db_tar.clone();
    bad_tar[512] ^= 0x01;
    assert_eq!(
        verify_repo_db(&keyring, "extra", &bad_tar, &bad_tar, Some(&db_sig), strict),
        Err(Error::PermissionDenied)
    );

    // Expired DB signature rejected
    let (_, exp_sig) = sign_openpgp_v4_ed25519(
        &seed,
        (now_s - 5000) as u32,
        (now_s - 4000) as u32,
        Some(100),
        &db_tar,
    );
    assert_eq!(
        verify_repo_db(&keyring, "extra", &db_tar, &db_tar, Some(&exp_sig), strict),
        Err(Error::PermissionDenied)
    );

    // Untrusted signing key rejected
    let (_, untrusted_sig) = sign_openpgp_v4_ed25519(
        &other_seed,
        (now_s - 1000) as u32,
        (now_s - 10) as u32,
        Some(86_400),
        &db_tar,
    );
    assert_eq!(
        verify_repo_db(
            &keyring,
            "extra",
            &db_tar,
            &db_tar,
            Some(&untrusted_sig),
            strict
        ),
        Err(Error::PermissionDenied)
    );

    // Missing required DB signature fails closed; unsigned official mirror checks per-pkg trusted issuer
    assert_eq!(
        verify_repo_db(&keyring, "extra", &db_tar, &db_tar, None, strict),
        Err(Error::PermissionDenied)
    );
    let unsigned_ok =
        verify_repo_db(&keyring, "extra", &db_tar, &db_tar, None, unsigned_pol).unwrap();
    assert!(!unsigned_ok.db_signed);

    // Unverified/spoofed revocation packet MUST NOT revoke a valid key
    let mut spoof_rev = key_pkt.clone();
    spoof_rev.extend_from_slice(&[0xC0 | 2, 2, 4, 0x20]);
    assert_eq!(Keyring::from_openpgp_bytes(&spoof_rev).unwrap().len(), 1);

    // Subkey requires valid 0x18 binding signature; verified 0x20 primary revocation purges BOTH primary & subkey
    let (sub_pk, _, _) = test_ed25519::keypair(&other_seed);
    let mut sub_pkt = encode_ed25519_public_key_packet(&sub_pk, (now_s - 500) as u32);
    sub_pkt[0] = 0xC0 | 14; // Tag 14 Public Subkey
    let mut unbound = key_pkt.clone();
    unbound.extend_from_slice(&sub_pkt);
    assert_eq!(Keyring::from_openpgp_bytes(&unbound).unwrap().len(), 1);

    let mut bind_payload = Vec::new();
    bind_payload.push(0x99);
    bind_payload.extend_from_slice(&((key_pkt.len() - 2) as u16).to_be_bytes());
    bind_payload.extend_from_slice(&key_pkt[2..]);
    bind_payload.push(0x99);
    bind_payload.extend_from_slice(&((sub_pkt.len() - 2) as u16).to_be_bytes());
    bind_payload.extend_from_slice(&sub_pkt[2..]);
    let (_, bind_sig) = sign_openpgp_v4_sig(
        &seed,
        0x18,
        (now_s - 1000) as u32,
        (now_s - 400) as u32,
        None,
        &bind_payload,
    );
    let mut bound = key_pkt.clone();
    bound.extend_from_slice(&sub_pkt);
    bound.extend_from_slice(&bind_sig);
    assert_eq!(Keyring::from_openpgp_bytes(&bound).unwrap().len(), 2);

    // Cryptographically verified 0x20 primary revocation before Tag 14 revokes primary AND ignores subkey
    let mut rev_payload = Vec::new();
    rev_payload.push(0x99);
    rev_payload.extend_from_slice(&((key_pkt.len() - 2) as u16).to_be_bytes());
    rev_payload.extend_from_slice(&key_pkt[2..]);
    let (_, rev_sig) = sign_openpgp_v4_sig(
        &seed,
        0x20,
        (now_s - 1000) as u32,
        (now_s - 5) as u32,
        None,
        &rev_payload,
    );
    let mut rev_before_sub = key_pkt.clone();
    rev_before_sub.extend_from_slice(&rev_sig);
    rev_before_sub.extend_from_slice(&sub_pkt);
    rev_before_sub.extend_from_slice(&bind_sig);
    let revoked_kr = Keyring::from_openpgp_bytes(&rev_before_sub).unwrap();
    assert!(revoked_kr.is_empty());
    assert_eq!(
        verify_repo_db(
            &revoked_kr,
            "extra",
            &db_tar,
            &db_tar,
            Some(&db_sig),
            strict
        ),
        Err(Error::PermissionDenied)
    );

    // Path traversal, duplicate names, ANSI escapes in DESC, and non-canonical base64 rejected
    let evil_tar = build_ustar_archive(&[("../evil/desc", d1.as_bytes())]);
    assert_eq!(
        parse_arch_db_tar("extra", &evil_tar),
        Err(Error::CorruptFrame)
    );
    let dup_tar =
        build_ustar_archive(&[("jq-1/desc", d2.as_bytes()), ("jq-2/desc", d2.as_bytes())]);
    assert_eq!(
        parse_arch_db_tar("extra", &dup_tar),
        Err(Error::CorruptFrame)
    );
    let ansi_desc = make_desc("evil", "1.0-1", "hi \x1b]52;c;pwn\x07", &sig_b64);
    assert_eq!(
        parse_arch_desc("extra", &ansi_desc),
        Err(Error::CorruptFrame)
    );
    assert_eq!(decode_base64("AB=="), Err(Error::CorruptFrame)); // non-zero trailing pad bits

    // Codec round-trip
    let enc = encode_repo_index(&synced).unwrap();
    assert_eq!(decode_repo_index(&enc).unwrap(), synced);
}

#[test]
fn deterministic_rsa2048_pkcs1v15_and_ed25519_small_order_rejection() {
    let n = from_hex(
        "db5cfb1637178918bf184c8a64e0f2478ebb8193e64cfd78691bf770e4683a22\
         e86847ddbc738d6a6766513e4d8515a1229cae28e2e09c56b3653263c5660a55\
         a2cb172425abae60470d3bb84597170c5373b3541dd851cdb7f1e63245be54c7\
         801c8d728b31d4cfe78e30b8d52fe8656ebcbe97368d5a919172855d611e21ff\
         82119b3ac1b35c20aff4ba36c336f0e29b85ba6a173a85101608281f7109697c\
         b58220c0ebd2f8ff2411b48fc230a59dcfd7d320a091227f12295f5254d8aed9\
         a5219978b67f20a87029864cff0377713b187d90b09886c459c70f47977ff65c\
         faa13769d190fa022af1a841c30bcb790bd557aab0bb1aeb5daeef87b4b9cbe3",
    );
    let e = from_hex("010001");
    let sig = from_hex(
        "35f162b172a0dbd064344661ca851fa197b1236688bf8bede46c343b72ff8b3f\
         3dd50822898d896d6b30e72f942bcc78cb9b3614f69f55501f46e437e7faf4b8\
         aee72eb21d26692e1af11bf4acc7ff15a000bcdd12290f453fa1842c34604666\
         c8e5803a27e1c8034abcdb739f3a8efdd9567a264cf5246324bc12656afb2c3e\
         7226181d3aaa41bf135640db1b74d57ec2d9e2f57f4af3c59f05c225d35c64bd\
         07e1356eba09c6785eaae40e384919ea45e858e1a9c074ee56205b6b5d135a93\
         e61afd0dfd8eb603e55c2f5bf8895b0ac8fd543bdccadbebda7465a41305c63d\
         d1c119f5c215f5243cbd17624d090151bd4d7a3c01c820ec80f7df6eac620701",
    );
    let digest = sha256(b"kest-rsa-2048-deterministic-vector");
    assert!(verify_rsa_pkcs1v15(&n, &e, &sig, HashAlgo::Sha256, &digest));

    // Tampered sig, wrong digest length, <2048-bit key, and even modulus all rejected
    let mut bad_sig = sig.clone();
    bad_sig[10] ^= 1;
    assert!(!verify_rsa_pkcs1v15(
        &n,
        &e,
        &bad_sig,
        HashAlgo::Sha256,
        &digest
    ));
    assert!(!verify_rsa_pkcs1v15(
        &n,
        &e,
        &sig,
        HashAlgo::Sha256,
        &digest[..16]
    ));
    assert!(!verify_rsa_pkcs1v15(
        &n[1..],
        &e,
        &sig,
        HashAlgo::Sha256,
        &digest
    ));
    let mut even_n = n.clone();
    *even_n.last_mut().unwrap() &= !1;
    assert!(!verify_rsa_pkcs1v15(
        &even_n,
        &e,
        &sig,
        HashAlgo::Sha256,
        &digest
    ));

    // Ed25519 identity / small-order public key (0, 1) MUST be rejected
    let mut id_pk = [0u8; 32];
    id_pk[0] = 1;
    let mut id_sig = [0u8; 64];
    id_sig[0] = 1;
    assert!(!verify_ed25519(&id_pk, b"any message", &id_sig));
}

//! Tier 1 Deterministic Simulation Tests for `kest-apps::pkg` (transitive dependency solving,
//! cryptographic package verification, ELF64 `DT_NEEDED` auditing, tar extraction, and atomic import).

use std::collections::BTreeSet;

use kest_apps::pgp::Keyring;
use kest_apps::pkg::{
    ImportRequest, audit_elf_closure, default_core_base_packages, extract_arch_pkg_tar,
    import_online_package, parse_elf64_needed, resolve_dependencies, verify_package_archive,
};
use kest_apps::repo::{MemoryTransport, RepoIndex, RepoPackage};
use kest_pal::{Clock, SimPal, Storage};
use kest_proto::Error;
use kest_store::sha256;

// Minimal synthetic ELF64 LE binary with PT_LOAD + PT_DYNAMIC + DT_STRTAB + DT_NEEDED entries.
fn build_synthetic_elf64(needed: &[&str]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut offsets = Vec::with_capacity(needed.len());
    for s in needed {
        offsets.push(strtab.len() as u64);
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
    }
    let dyn_off = 0x100usize;
    let dyn_entries = needed.len() + 3; // NEEDED* + STRTAB + STRSZ + NULL
    let dyn_len = dyn_entries * 16;
    let strtab_off = (dyn_off + dyn_len + 15) & !15;
    let total_len = strtab_off + strtab.len();
    let mut buf = vec![0u8; total_len];

    // ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELF64
    buf[5] = 1; // LE
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2

    // Program header 0: PT_LOAD covering entire file at vaddr 0x400000
    let base_va = 0x400000u64;
    let ph0 = 64;
    buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&base_va.to_le_bytes()); // p_vaddr
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_filesz

    // Program header 1: PT_DYNAMIC
    let ph1 = 64 + 56;
    buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    buf[ph1 + 8..ph1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&(base_va + dyn_off as u64).to_le_bytes());
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&(dyn_len as u64).to_le_bytes());

    let mut pos = dyn_off;
    for off in offsets {
        buf[pos..pos + 8].copy_from_slice(&1u64.to_le_bytes()); // DT_NEEDED
        buf[pos + 8..pos + 16].copy_from_slice(&off.to_le_bytes());
        pos += 16;
    }
    buf[pos..pos + 8].copy_from_slice(&5u64.to_le_bytes()); // DT_STRTAB
    buf[pos + 8..pos + 16].copy_from_slice(&(base_va + strtab_off as u64).to_le_bytes());
    pos += 16;
    buf[pos..pos + 8].copy_from_slice(&10u64.to_le_bytes()); // DT_STRSZ
    buf[pos + 8..pos + 16].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
    pos += 16;
    buf[pos..pos + 16].fill(0); // DT_NULL

    buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
    buf
}

fn build_pkg_tar(entries: &[(&str, u8, u32, &[u8], &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, typeflag, mode, data, linkname) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz = if typeflag == b'0' { data.len() } else { 0 };
        hdr[124..136].copy_from_slice(format!("{sz:011o}\0").as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: usize = hdr.iter().map(|&b| b as usize).sum();
        hdr[148..156].copy_from_slice(format!("{csum:06o}\0 ").as_bytes());
        out.extend_from_slice(&hdr);
        if typeflag == b'0' {
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.extend_from_slice(&vec![0u8; 512 - rem]);
            }
        }
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

// Re-use minimal RFC 8032 Ed25519 signing for self-contained package signature test vectors.
mod ed_sign {
    use kest_apps::pgp::{HashAlgo, Sha512, encode_ed25519_public_key_packet};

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
            const TP: [u64; 5] = [
                0x000fffffffffffda,
                0x000ffffffffffffe,
                0x000ffffffffffffe,
                0x000ffffffffffffe,
                0x000ffffffffffffe,
            ];
            Self::reduce([
                u128::from(self.0[0]) + u128::from(TP[0]) - u128::from(o.0[0]),
                u128::from(self.0[1]) + u128::from(TP[1]) - u128::from(o.0[1]),
                u128::from(self.0[2]) + u128::from(TP[2]) - u128::from(o.0[2]),
                u128::from(self.0[3]) + u128::from(TP[3]) - u128::from(o.0[3]),
                u128::from(self.0[4]) + u128::from(TP[4]) - u128::from(o.0[4]),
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
            let mut res = Self::ONE;
            let mut base = self;
            let mut p2 = [0xFFu8; 32];
            p2[0] = 0xEB;
            p2[31] = 0x7F;
            for byte in p2 {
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
            let mut out = self.y.mul(zi).to_bytes();
            out[31] |= (self.x.mul(zi).to_bytes()[0] & 1) << 7;
            out
        }
    }

    fn mod_l_le(mut val_le: Vec<u8>) -> [u8; 32] {
        val_le.reverse();
        let l = L_BE;
        let cmp = |a: &[u8], b: &[u8]| {
            let sa = a.iter().position(|&x| x != 0).unwrap_or(a.len());
            let sb = b.iter().position(|&x| x != 0).unwrap_or(b.len());
            (a.len() - sa)
                .cmp(&(b.len() - sb))
                .then_with(|| a[sa..].cmp(&b[sb..]))
        };
        let blen = |a: &[u8]| -> usize {
            a.iter().position(|&x| x != 0).map_or(0, |i| {
                (a.len() - 1 - i) * 8 + (8 - a[i].leading_zeros() as usize)
            })
        };
        let l_bits = blen(&l);
        while cmp(&val_le, &l) != std::cmp::Ordering::Less {
            let sh = blen(&val_le).saturating_sub(l_bits);
            let make = |s: usize| {
                let mut out = vec![0u8; val_le.len()];
                let (bs, bi) = (s / 8, s % 8);
                for i in 0..32 {
                    if i + bs < out.len() {
                        let d = out.len() - 1 - (i + bs);
                        out[d] |= l[31 - i] << bi;
                        if bi > 0 && d > 0 {
                            out[d - 1] |= l[31 - i] >> (8 - bi);
                        }
                    }
                }
                out
            };
            let mut sub = make(sh);
            if cmp(&val_le, &sub) == std::cmp::Ordering::Less {
                sub = make(sh - 1);
            }
            let mut br = 0i16;
            for i in (0..val_le.len()).rev() {
                let d = (val_le[i] as i16) - (sub[i] as i16) - br;
                if d < 0 {
                    val_le[i] = (d + 256) as u8;
                    br = 1;
                } else {
                    val_le[i] = d as u8;
                    br = 0;
                }
            }
        }
        let mut out = [0u8; 32];
        let s = val_le.len().saturating_sub(32);
        out[32 - (val_le.len() - s)..].copy_from_slice(&val_le[s..]);
        out.reverse();
        out
    }

    fn sha1_fp(body: &[u8]) -> [u8; 20] {
        let mut st: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let mut d = Vec::with_capacity(3 + body.len());
        d.push(0x99);
        d.extend_from_slice(&(body.len() as u16).to_be_bytes());
        d.extend_from_slice(body);
        let bits = (d.len() as u64) * 8;
        d.push(0x80);
        while (d.len() % 64) != 56 {
            d.push(0);
        }
        d.extend_from_slice(&bits.to_be_bytes());
        for blk in d.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    blk[i * 4],
                    blk[i * 4 + 1],
                    blk[i * 4 + 2],
                    blk[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = st;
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
            for (s, v) in st.iter_mut().zip([a, b, c, d, e]) {
                *s = s.wrapping_add(v);
            }
        }
        let mut out = [0u8; 20];
        for (i, w) in st.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn sign_pgp(seed: &[u8; 32], created: u32, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut hs = Sha512::new();
        hs.update(seed);
        let d = hs.finalize();
        let mut a = [0u8; 32];
        a.copy_from_slice(&d[0..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let mut pfx = [0u8; 32];
        pfx.copy_from_slice(&d[32..64]);
        let pk = Pt::base().mul_scalar(&a).compress();
        let key_pkt = encode_ed25519_public_key_packet(&pk, created - 100);
        let fp = sha1_fp(&key_pkt[2..]);

        let mut hashed = vec![5, 2];
        hashed.extend_from_slice(&created.to_be_bytes());
        hashed.extend_from_slice(&[22, 33, 4]);
        hashed.extend_from_slice(&fp);
        let hdr = [4, 0, 22, HashAlgo::Sha512 as u8, 0, hashed.len() as u8];
        let mut tr = [0x04, 0xFF, 0, 0, 0, 0];
        tr[2..6].copy_from_slice(&(6u32 + hashed.len() as u32).to_be_bytes());
        let mut hm = Sha512::new();
        hm.update(data);
        hm.update(&hdr);
        hm.update(&hashed);
        hm.update(&tr);
        let dig = hm.finalize();

        let mut hr = Sha512::new();
        hr.update(&pfx);
        hr.update(&dig);
        let r_le = mod_l_le(hr.finalize().to_vec());
        let r_pt = Pt::base().mul_scalar(&r_le).compress();
        let mut hk = Sha512::new();
        hk.update(&r_pt);
        hk.update(&pk);
        hk.update(&dig);
        let k_le = mod_l_le(hk.finalize().to_vec());
        let mut prod = vec![0u8; 65];
        for i in 0..32 {
            let mut c = 0u32;
            for j in 0..32 {
                let v = (k_le[i] as u32) * (a[j] as u32) + (prod[i + j] as u32) + c;
                prod[i + j] = (v & 0xFF) as u8;
                c = v >> 8;
            }
            prod[i + 32] = ((prod[i + 32] as u32) + c) as u8;
        }
        let mut c = 0u32;
        for i in 0..32 {
            let v = (prod[i] as u32) + (r_le[i] as u32) + c;
            prod[i] = (v & 0xFF) as u8;
            c = v >> 8;
        }
        if c > 0 {
            prod[32] = ((prod[32] as u32) + c) as u8;
        }
        let s_le = mod_l_le(prod);

        let mpi = |b: &[u8]| {
            let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
            let sl = &b[i..];
            let bits = if sl.is_empty() {
                0u16
            } else {
                ((sl.len() - 1) * 8 + (8 - sl[0].leading_zeros() as usize)) as u16
            };
            let mut o = bits.to_be_bytes().to_vec();
            o.extend_from_slice(sl);
            o
        };
        let mut body = Vec::new();
        body.extend_from_slice(&hdr);
        body.extend_from_slice(&hashed);
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&dig[0..2]);
        body.extend_from_slice(&mpi(&r_pt));
        body.extend_from_slice(&mpi(&s_le));
        let mut pkt = vec![0xC2, body.len() as u8];
        pkt.extend_from_slice(&body);
        (key_pkt, pkt)
    }
}

#[test]
fn elf64_needed_parser_and_closure_auditor() {
    let elf = build_synthetic_elf64(&["libc.so.6", "libonig.so.5"]);
    assert_eq!(
        parse_elf64_needed(&elf).unwrap(),
        vec!["libc.so.6", "libonig.so.5"]
    );
    assert!(
        parse_elf64_needed(b"#!/bin/sh\necho hi\n")
            .unwrap()
            .is_empty()
    );

    let lib = build_synthetic_elf64(&["libc.so.6"]);
    let base: BTreeSet<String> = ["libc.so.6"].into_iter().map(String::from).collect();
    let files = vec![
        kest_apps::ExtractedFile {
            rel_path: String::from("jq"),
            bytes: elf.clone(),
            sha256: sha256(&elf),
            executable: true,
        },
        kest_apps::ExtractedFile {
            rel_path: String::from("libonig.so.5"),
            bytes: lib.clone(),
            sha256: sha256(&lib),
            executable: false,
        },
    ];
    assert!(audit_elf_closure(&files, &base).unwrap().is_empty());
    // Missing libonig.so.5 must be flagged!
    assert_eq!(
        audit_elf_closure(&files[..1], &base).unwrap(),
        vec!["libonig.so.5"]
    );
}

#[test]
fn sim_online_package_import_deps_elf_audit_tamper_and_power_cut() {
    let mut pal = SimPal::new(83);
    let now_s = (pal.now_wall_ns() / 1_000_000_000) as u32;
    let seed = [0x55u8; 32];

    let lib_elf = build_synthetic_elf64(&["libc.so.6"]);
    let onig_tar = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = oniguruma\npkgver = 6.9.10-3\n",
            "",
        ),
        ("usr/lib/libonig.so.5.4.0", b'0', 0o755, &lib_elf, ""),
        ("usr/lib/libonig.so.5", b'2', 0o777, b"", "libonig.so.5.4.0"),
    ]);
    let jq_elf = build_synthetic_elf64(&["libc.so.6", "libonig.so.5"]);
    let jq_tar = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = jq\npkgver = 1.8.2-1\n",
            "",
        ),
        ("usr/bin/jq", b'0', 0o755, &jq_elf, ""),
    ]);

    let (key_pkt, onig_sig) = ed_sign::sign_pgp(&seed, now_s - 50, &onig_tar);
    let (_, jq_sig) = ed_sign::sign_pgp(&seed, now_s - 50, &jq_tar);
    let keyring = Keyring::from_openpgp_bytes(&key_pkt).unwrap();

    let onig_pkg = RepoPackage {
        repo: String::from("extra"),
        name: String::from("oniguruma"),
        version: String::from("6.9.10-3"),
        base: String::from("oniguruma"),
        desc: String::from("Regex library"),
        filename: String::from("oniguruma-6.9.10-3-x86_64.pkg.tar"),
        csize: onig_tar.len() as u64,
        isize: onig_tar.len() as u64,
        sha256: sha256(&onig_tar),
        pgpsig: onig_sig,
        depends: vec![String::from("glibc>=2.38")],
        provides: vec![String::from("libonig.so=5-64")],
        build_date: 1700000000,
        arch: String::from("x86_64"),
    };
    let jq_pkg = RepoPackage {
        repo: String::from("extra"),
        name: String::from("jq"),
        version: String::from("1.8.2-1"),
        base: String::from("jq"),
        desc: String::from("Command-line JSON processor"),
        filename: String::from("jq-1.8.2-1-x86_64.pkg.tar"),
        csize: jq_tar.len() as u64,
        isize: jq_tar.len() as u64,
        sha256: sha256(&jq_tar),
        pgpsig: jq_sig,
        depends: vec![String::from("glibc"), String::from("oniguruma")],
        provides: vec![],
        build_date: 1700000000,
        arch: String::from("x86_64"),
    };

    let idx = RepoIndex {
        repo_name: String::from("extra"),
        synced_at_unix_s: u64::from(now_s),
        max_age_s: 86400,
        db_sha256: [0; 32],
        db_signed: true,
        packages: vec![jq_pkg.clone(), onig_pkg.clone()],
    };
    let base_pkgs = default_core_base_packages();
    let base_sonames: BTreeSet<String> = ["libc.so.6"].into_iter().map(String::from).collect();

    // Dependency solver returns dependency first, target last, skipping base glibc
    let idx_slice = [idx.clone()];
    let closure = resolve_dependencies(&idx_slice, "jq", &base_pkgs).unwrap();
    assert_eq!(
        closure.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        vec!["oniguruma", "jq"]
    );

    let mirror = "https://mirror.example";
    let mut transport = MemoryTransport::new();
    transport.insert(
        format!("{mirror}/extra/os/x86_64/{}", onig_pkg.filename),
        onig_tar.clone(),
    );
    transport.insert(
        format!("{mirror}/extra/os/x86_64/{}", jq_pkg.filename),
        jq_tar.clone(),
    );

    let req = ImportRequest {
        indices: std::slice::from_ref(&idx),
        mirror_base: mirror,
        store_root: "/data/home/dev/.local/share/kest",
        target_spec: "jq",
        base_packages: &base_pkgs,
        base_sonames: &base_sonames,
    };
    let imported = import_online_package(&mut pal, &mut transport, &keyring, &req).unwrap();
    assert_eq!(imported.release, "jq@1.8.2-1");
    assert_eq!(imported.bin_name, "jq");
    assert_eq!(
        imported.resolved_packages,
        vec!["oniguruma@6.9.10-3", "jq@1.8.2-1"]
    );
    assert!(
        imported
            .files
            .iter()
            .any(|f| f.rel_path == "jq" && f.executable)
    );
    assert!(
        imported
            .files
            .iter()
            .any(|f| f.rel_path == "libonig.so.5" && !f.executable)
    );

    // Durable across abrupt SimPal power cut
    pal.power_cut();
    let manifest = String::from_utf8(
        pal.read_file("/data/home/dev/.local/share/kest/imported/manifest.tsv")
            .unwrap(),
    )
    .unwrap();
    assert!(manifest.contains("jq@1.8.2-1\tjq\tjq\t"));
    assert!(manifest.contains("jq@1.8.2-1\tjq\tlibonig.so.5\t"));

    // Tampered package archive fails SHA-256 verification before extraction
    let mut bad_jq = jq_tar.clone();
    bad_jq[512] ^= 0x01;
    assert_eq!(
        verify_package_archive(&keyring, &jq_pkg, &bad_jq, u64::from(now_s)),
        Err(Error::CorruptFrame)
    );

    // Setuid binary inside tar rejected
    let suid_tar = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = jq\npkgver = 1.8.2-1\n",
            "",
        ),
        ("usr/bin/jq", b'0', 0o4755, &jq_elf, ""),
    ]);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &suid_tar),
        Err(Error::CorruptFrame)
    );

    // Bitrot in store blob is automatically healed on re-import via DataStore::put_blob
    let jq_hex = kest_store::sha256_digest(&jq_elf).to_hex();
    let jq_blob = format!("/data/home/dev/.local/share/kest/store/sha256/{jq_hex}");
    pal.write_atomic(&jq_blob, b"corrupted-bitrot").unwrap();
    let _ = import_online_package(&mut pal, &mut transport, &keyring, &req).unwrap();
    assert_eq!(pal.read_file(&jq_blob).unwrap(), jq_elf);

    // Corrupt non-UTF-8 imported/manifest.tsv fails closed instead of silently wiping history
    pal.write_atomic(
        "/data/home/dev/.local/share/kest/imported/manifest.tsv",
        &[0xff, 0xfe, 0xfd],
    )
    .unwrap();
    assert_eq!(
        import_online_package(&mut pal, &mut transport, &keyring, &req),
        Err(Error::CorruptFrame)
    );

    // Missing ELF dependency fails closure audit before touching store
    let empty_sonames = BTreeSet::new();
    let bad_req = ImportRequest {
        base_sonames: &empty_sonames,
        ..req
    };
    assert_eq!(
        import_online_package(&mut pal, &mut transport, &keyring, &bad_req),
        Err(Error::NotFound)
    );
}

#[test]
fn adversarial_pkginfo_deps_tar_bombs_hardlinks_pax_and_elf_overflows() {
    let script = b"#!/bin/sh\necho ok\n";
    let dummy_pkg = |name: &str, ver: &str, deps: Vec<&str>, provs: Vec<&str>| RepoPackage {
        repo: String::from("extra"),
        name: name.to_owned(),
        version: ver.to_owned(),
        base: name.to_owned(),
        desc: String::new(),
        filename: format!("{name}-{ver}-x86_64.pkg.tar"),
        csize: 0,
        isize: 0,
        sha256: [0; 32],
        pgpsig: vec![],
        depends: deps.into_iter().map(String::from).collect(),
        provides: provs.into_iter().map(String::from).collect(),
        build_date: 1700000000,
        arch: String::from("x86_64"),
    };

    // 1. .PKGINFO identity enforcement (missing / mismatched name / mismatched version)
    let jq_pkg = dummy_pkg("jq", "1.8.2-1", vec![], vec![]);
    let no_pkginfo = build_pkg_tar(&[("usr/bin/jq", b'0', 0o755, script, "")]);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &no_pkginfo),
        Err(Error::CorruptFrame)
    );
    let spoofed_name = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = other\npkgver = 1.8.2-1\n",
            "",
        ),
        ("usr/bin/jq", b'0', 0o755, script, ""),
    ]);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &spoofed_name),
        Err(Error::CorruptFrame)
    );
    let spoofed_ver = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = jq\npkgver = 1.0.0-1\n",
            "",
        ),
        ("usr/bin/jq", b'0', 0o755, script, ""),
    ]);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &spoofed_ver),
        Err(Error::CorruptFrame)
    );

    // 2. Hard links (typeflag '1') materialized cleanly
    let hl_tar = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = jq\npkgver = 1.8.2-1\n",
            "",
        ),
        ("usr/bin/jq", b'0', 0o755, script, ""),
        ("usr/bin/jq-alias", b'1', 0o755, b"", "usr/bin/jq"),
    ]);
    let ext = extract_arch_pkg_tar(&jq_pkg, &hl_tar).unwrap();
    assert_eq!(ext.bin_names, vec!["jq", "jq-alias"]);

    // 3. Symlink amplification bomb (> MAX_PKG_EXTRACT_BYTES materialized) rejected cleanly
    let big_blob = vec![0x41u8; 1024 * 1024]; // 1 MiB
    let mut bomb_entries: Vec<(String, u8, u32, Vec<u8>, String)> = vec![
        (
            String::from(".PKGINFO"),
            b'0',
            0o644,
            b"pkgname = jq\npkgver = 1.8.2-1\n".to_vec(),
            String::new(),
        ),
        (
            String::from("usr/bin/jq"),
            b'0',
            0o755,
            big_blob,
            String::new(),
        ),
    ];
    for i in 0..70 {
        bomb_entries.push((
            format!("usr/bin/link{i}"),
            b'2',
            0o777,
            Vec::new(),
            String::from("jq"),
        ));
    }
    let bomb_refs: Vec<(&str, u8, u32, &[u8], &str)> = bomb_entries
        .iter()
        .map(|(n, tf, m, d, l)| (n.as_str(), *tf, *m, d.as_slice(), l.as_str()))
        .collect();
    let bomb_tar = build_pkg_tar(&bomb_refs);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &bomb_tar),
        Err(Error::CorruptFrame)
    );

    // 4. Tar traversal, backslash symlink target, symlink loop, and PAX rec_len overflow
    let trav = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = jq\npkgver = 1.8.2-1\n",
            "",
        ),
        ("../evil", b'0', 0o755, script, ""),
    ]);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &trav),
        Err(Error::CorruptFrame)
    );

    let bad_link = build_pkg_tar(&[
        (
            ".PKGINFO",
            b'0',
            0o644,
            b"pkgname = jq\npkgver = 1.8.2-1\n",
            "",
        ),
        ("usr/bin/jq", b'2', 0o777, b"", "a\\b"),
    ]);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &bad_link),
        Err(Error::CorruptFrame)
    );

    let pax_overflow_body = format!("11 path=a/b\n{} path=x\n", usize::MAX);
    let pax_overflow = build_pkg_tar(&[
        ("PaxHeader", b'x', 0o644, pax_overflow_body.as_bytes(), ""),
        ("usr/bin/jq", b'0', 0o755, script, ""),
    ]);
    assert_eq!(
        extract_arch_pkg_tar(&jq_pkg, &pax_overflow),
        Err(Error::CorruptFrame)
    );

    // 5. ELF64 e_phoff overflow & out-of-segment DT_STRTAB rejected without panic
    let mut bad_elf = build_synthetic_elf64(&["libc.so.6"]);
    bad_elf[32..40].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
    assert_eq!(parse_elf64_needed(&bad_elf), Err(Error::CorruptFrame));

    // 6. Dependency cycles, PROVIDES-resolved base skip, and version constraint enforcement
    let ncurses = dummy_pkg("ncurses", "6.5-3", vec![], vec!["libncursesw.so=6-64"]);
    let cyc_a = dummy_pkg(
        "cyc-a",
        "1.0-1",
        vec!["cyc-b", "libncursesw.so=6-64"],
        vec![],
    );
    let cyc_b = dummy_pkg("cyc-b", "1.0-1", vec!["cyc-a"], vec![]);
    let old_bar = dummy_pkg("bar", "1.5-1", vec![], vec!["libbar.so=5-64"]);
    let needs_new_bar = dummy_pkg("needbar", "1.0-1", vec!["bar>=2.0"], vec![]);
    let needs_new_so = dummy_pkg("needso", "1.0-1", vec!["libbar.so=6-64"], vec![]);
    let idx = RepoIndex {
        repo_name: String::from("extra"),
        synced_at_unix_s: 1700000000,
        max_age_s: 86400,
        db_sha256: [0; 32],
        db_signed: true,
        packages: vec![ncurses, cyc_a, cyc_b, old_bar, needs_new_bar, needs_new_so],
    };
    let base = default_core_base_packages();
    let idx_slice = [idx];
    let resolved = resolve_dependencies(&idx_slice, "cyc-a", &base).unwrap();
    let names: Vec<&str> = resolved.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["cyc-b", "cyc-a"]); // ncurses skipped via base_provided!
    assert_eq!(
        resolve_dependencies(&idx_slice, "needbar", &base),
        Err(Error::NotFound)
    );
    assert_eq!(
        resolve_dependencies(&idx_slice, "needso", &base),
        Err(Error::NotFound)
    );
}

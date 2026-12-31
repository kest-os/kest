//! Pure-Rust signed Arch Linux repository (`core`/`extra`) index parser, verifier, cache, and search.
//!
//! Zero `pacman`, zero Nix, zero AUR, zero third-party crates. All storage and clock access
//! crosses `kest-pal`, enabling deterministic `SimPal` verification of valid, expired,
//! tampered, and offline repository caches.

use std::collections::{BTreeMap, BTreeSet};

use kest_pal::{Clock, Storage};
use kest_proto::{Error, Result, crc32};
use kest_store::{SHA256_LEN, sha256};

use crate::pgp::{Keyring, parse_signature_packet};

pub const REPO_CACHE_MAGIC: [u8; 4] = *b"KRI1";
pub const DEFAULT_INDEX_MAX_AGE_S: u64 = 24 * 60 * 60;
pub const MAX_DB_TAR_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_REPO_PACKAGES: usize = 65_536;

/// Configured upstream repository source (`core` or `extra`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSource {
    pub name: String,
    pub db_url: String,
    pub sig_url: Option<String>,
    pub require_db_sig: bool,
}

impl RepoSource {
    pub fn arch_official(name: &str, mirror_base: &str) -> Result<Self> {
        validate_repo_name(name)?;
        let base = mirror_base.trim_end_matches('/');
        if !base.starts_with("https://") {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            name: name.to_owned(),
            db_url: format!("{base}/{name}/os/x86_64/{name}.db"),
            sig_url: Some(format!("{base}/{name}/os/x86_64/{name}.db.sig")),
            require_db_sig: false,
        })
    }

    pub fn signed_custom(name: &str, db_url: &str, sig_url: &str) -> Result<Self> {
        validate_repo_name(name)?;
        Ok(Self {
            name: name.to_owned(),
            db_url: db_url.to_owned(),
            sig_url: Some(sig_url.to_owned()),
            require_db_sig: true,
        })
    }
}

/// Verified package metadata entry parsed from an Arch repository `desc` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoPackage {
    pub repo: String,
    pub name: String,
    pub version: String,
    pub base: String,
    pub desc: String,
    pub filename: String,
    pub csize: u64,
    pub isize: u64,
    pub sha256: [u8; SHA256_LEN],
    pub pgpsig: Vec<u8>,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
    pub build_date: u64,
    pub arch: String,
}

/// Verified repository index cached under `<store_root>/repo/<name>.idx`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoIndex {
    pub repo_name: String,
    pub synced_at_unix_s: u64,
    pub max_age_s: u64,
    pub db_sha256: [u8; SHA256_LEN],
    pub db_signed: bool,
    pub packages: Vec<RepoPackage>,
}

/// Narrow transport abstraction for fetching repository `.db` / `.db.sig` payloads.
pub trait RepoTransport {
    /// Fetch raw bytes from `url`. Return `Err(Error::NotFound)` on HTTP 404.
    fn fetch(&mut self, url: &str) -> Result<Vec<u8>>;
    /// Decompress `.db` bytes into a POSIX `ustar` archive (identity for uncompressed `.tar`).
    fn decompress_db(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        if raw.starts_with(&[0x1f, 0x8b]) {
            return Err(Error::Unavailable);
        }
        Ok(raw.to_vec())
    }
}

/// Deterministic in-memory transport for `SimPal` and unit tests.
#[derive(Default)]
pub struct MemoryTransport {
    files: BTreeMap<String, Vec<u8>>,
    offline: bool,
}

impl MemoryTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, url: impl Into<String>, bytes: Vec<u8>) {
        self.files.insert(url.into(), bytes);
    }

    pub fn set_offline(&mut self, offline: bool) {
        self.offline = offline;
    }
}

impl RepoTransport for MemoryTransport {
    fn fetch(&mut self, url: &str) -> Result<Vec<u8>> {
        if self.offline {
            return Err(Error::Unavailable);
        }
        self.files.get(url).cloned().ok_or(Error::NotFound)
    }
}

pub fn validate_repo_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub fn validate_pkg_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with(['.', '-'])
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'+' | b'-'))
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn validate_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 256
        || name.starts_with(['.', '-'])
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'+' | b'-'))
    {
        return Err(Error::CorruptFrame);
    }
    Ok(())
}

fn validate_safe_text(s: &str, max_len: usize) -> Result<()> {
    if s.len() > max_len || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::CorruptFrame);
    }
    Ok(())
}

/// Decode standard RFC 4648 base64 (ignoring ASCII whitespace such as line wraps).
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    let mut pad = 0usize;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            if pad > 2 {
                return Err(Error::CorruptFrame);
            }
            continue;
        }
        if pad > 0 {
            return Err(Error::CorruptFrame);
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(Error::CorruptFrame),
        };
        vals.push(v);
    }
    if !(vals.len() + pad).is_multiple_of(4) || vals.len() % 4 == 1 {
        return Err(Error::CorruptFrame);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0usize;
    while i + 4 <= vals.len() {
        let (a, b, c, d) = (vals[i], vals[i + 1], vals[i + 2], vals[i + 3]);
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match vals.len() - i {
        0 => {}
        2 => {
            let (a, b) = (vals[i], vals[i + 1]);
            if (b & 0x0F) != 0 {
                return Err(Error::CorruptFrame);
            }
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let (a, b, c) = (vals[i], vals[i + 1], vals[i + 2]);
            if (c & 0x03) != 0 {
                return Err(Error::CorruptFrame);
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err(Error::CorruptFrame),
    }
    Ok(out)
}

/// Parse a 64-character hexadecimal SHA-256 string into 32 raw bytes.
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; SHA256_LEN]> {
    let s = hex.trim();
    if s.len() != 64 {
        return Err(Error::CorruptFrame);
    }
    let mut out = [0u8; SHA256_LEN];
    let bytes = s.as_bytes();
    for i in 0..SHA256_LEN {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::CorruptFrame),
    }
}

/// Parse a single Arch repository `desc` file into a strictly validated [`RepoPackage`].
pub fn parse_arch_desc(repo_name: &str, text: &str) -> Result<RepoPackage> {
    validate_repo_name(repo_name)?;
    let mut sections: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut current: Option<&str> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            current = None;
            continue;
        }
        if line.starts_with('%') && line.ends_with('%') && line.len() > 2 {
            current = Some(&line[1..line.len() - 1]);
            sections.entry(current.unwrap()).or_default();
        } else if let Some(sec) = current {
            sections.entry(sec).or_default().push(line);
        }
    }

    let first = |k: &str| -> Result<&str> {
        sections
            .get(k)
            .and_then(|v| v.first().copied())
            .filter(|s| !s.is_empty())
            .ok_or(Error::CorruptFrame)
    };

    let name = first("NAME")?;
    validate_pkg_name(name)?;
    let version = first("VERSION")?;
    if version.len() > 96 || version.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Error::CorruptFrame);
    }
    let filename = first("FILENAME")?;
    validate_filename(filename)?;
    let arch = first("ARCH")?;
    if arch != "x86_64" && arch != "any" {
        return Err(Error::CorruptFrame);
    }
    let sha256_bytes = parse_sha256_hex(first("SHA256SUM")?)?;
    let pgpsig_raw = sections
        .get("PGPSIG")
        .map(|lines| lines.join(""))
        .filter(|s| !s.is_empty())
        .ok_or(Error::CorruptFrame)?;
    let pgpsig = decode_base64(&pgpsig_raw)?;
    let _ = parse_signature_packet(&pgpsig)?;

    let base = sections
        .get("BASE")
        .and_then(|v| v.first().copied())
        .unwrap_or(name)
        .to_owned();
    validate_safe_text(&base, 128)?;
    let desc = sections
        .get("DESC")
        .map(|v| v.join(" "))
        .unwrap_or_default();
    validate_safe_text(&desc, 4096)?;
    let parse_opt_u64 = |k: &str| -> Result<u64> {
        match sections.get(k).and_then(|v| v.first().copied()) {
            None | Some("") => Ok(0),
            Some(s) => s.parse::<u64>().map_err(|_| Error::CorruptFrame),
        }
    };
    let csize = parse_opt_u64("CSIZE")?;
    let isize = parse_opt_u64("ISIZE")?;
    let build_date = parse_opt_u64("BUILDDATE")?;
    let parse_list = |k: &str| -> Result<Vec<String>> {
        let list = sections.get(k).map(Vec::as_slice).unwrap_or(&[]);
        if list.len() > 4096 {
            return Err(Error::CorruptFrame);
        }
        let mut out = Vec::with_capacity(list.len());
        for &item in list {
            validate_safe_text(item, 256)?;
            out.push(item.to_owned());
        }
        Ok(out)
    };
    let depends = parse_list("DEPENDS")?;
    let provides = parse_list("PROVIDES")?;

    Ok(RepoPackage {
        repo: repo_name.to_owned(),
        name: name.to_owned(),
        version: version.to_owned(),
        base,
        desc,
        filename: filename.to_owned(),
        csize,
        isize,
        sha256: sha256_bytes,
        pgpsig,
        depends,
        provides,
        build_date,
        arch: arch.to_owned(),
    })
}

/// Parse an uncompressed POSIX `ustar` Arch `.db` tar archive into validated [`RepoPackage`] entries.
pub fn parse_arch_db_tar(repo_name: &str, tar_bytes: &[u8]) -> Result<Vec<RepoPackage>> {
    validate_repo_name(repo_name)?;
    if tar_bytes.len() > MAX_DB_TAR_BYTES || !tar_bytes.len().is_multiple_of(512) {
        return Err(Error::CorruptFrame);
    }
    let mut packages = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut offset = 0usize;
    let mut pax_path: Option<String> = None;

    while offset + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[offset..offset + 512];
        offset += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_header_checksum(hdr)?;
        let size = parse_tar_octal(&hdr[124..136])?;
        let typeflag = hdr[156];
        let padded = size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or(Error::CorruptFrame)?;
        let end = offset.checked_add(size).ok_or(Error::CorruptFrame)?;
        let next = offset.checked_add(padded).ok_or(Error::CorruptFrame)?;
        if next > tar_bytes.len() {
            return Err(Error::CorruptFrame);
        }
        let body = &tar_bytes[offset..end];
        offset = next;

        if typeflag == b'x' {
            pax_path = parse_pax_path(body)?;
            continue;
        }
        let name = if let Some(p) = pax_path.take() {
            p
        } else {
            parse_tar_name(hdr)?
        };
        if name.starts_with('/')
            || name.contains('\\')
            || name.contains('\0')
            || name.split('/').any(|seg| seg == ".." || seg == ".")
        {
            return Err(Error::CorruptFrame);
        }
        if (typeflag == 0 || typeflag == b'0')
            && let Some((dir, file)) = name.split_once('/')
            && !dir.is_empty()
            && !file.contains('/')
            && file == "desc"
        {
            if packages.len() >= MAX_REPO_PACKAGES {
                return Err(Error::InvalidInput);
            }
            let text = std::str::from_utf8(body).map_err(|_| Error::CorruptFrame)?;
            let pkg = parse_arch_desc(repo_name, text)?;
            if !seen_names.insert(pkg.name.clone()) {
                return Err(Error::CorruptFrame);
            }
            packages.push(pkg);
        }
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    Ok(packages)
}

fn verify_tar_header_checksum(hdr: &[u8]) -> Result<()> {
    let expected = parse_tar_octal(&hdr[148..156])?;
    let mut sum = 0usize;
    for (i, &b) in hdr.iter().enumerate() {
        sum += if (148..156).contains(&i) {
            32
        } else {
            b as usize
        };
    }
    if sum != expected {
        return Err(Error::CorruptFrame);
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<usize> {
    let s = std::str::from_utf8(field)
        .map_err(|_| Error::CorruptFrame)?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    if !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(Error::CorruptFrame);
    }
    usize::from_str_radix(s, 8).map_err(|_| Error::CorruptFrame)
}

fn parse_tar_name(hdr: &[u8]) -> Result<String> {
    fn cut(s: &[u8]) -> Result<&str> {
        let len = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        std::str::from_utf8(&s[..len]).map_err(|_| Error::CorruptFrame)
    }
    let name = cut(&hdr[0..100])?;
    let prefix = cut(&hdr[345..500])?;
    if prefix.is_empty() {
        Ok(name.to_owned())
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

fn parse_pax_path(body: &[u8]) -> Result<Option<String>> {
    let mut pos = 0usize;
    let mut found = None;
    while pos < body.len() {
        let sp = body[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or(Error::CorruptFrame)?;
        let len_str = std::str::from_utf8(&body[pos..pos + sp]).map_err(|_| Error::CorruptFrame)?;
        let rec_len: usize = len_str.parse().map_err(|_| Error::CorruptFrame)?;
        let end = pos.checked_add(rec_len).ok_or(Error::CorruptFrame)?;
        if rec_len <= sp + 2 || end > body.len() || body[end - 1] != b'\n' {
            return Err(Error::CorruptFrame);
        }
        let kv = &body[pos + sp + 1..end - 1];
        if let Some(val) = kv.strip_prefix(b"path=") {
            let p = std::str::from_utf8(val).map_err(|_| Error::CorruptFrame)?;
            found = Some(p.to_owned());
        }
        pos = end;
    }
    Ok(found)
}

/// Verification policy for [`verify_repo_db`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepoVerifyPolicy {
    pub require_db_sig: bool,
    pub now_unix_s: u64,
    pub max_age_s: u64,
}

/// Strictly verify repository DB bytes against `keyring` before trusting any package metadata.
pub fn verify_repo_db(
    keyring: &Keyring,
    repo_name: &str,
    raw_db_bytes: &[u8],
    tar_bytes: &[u8],
    sig_bytes: Option<&[u8]>,
    policy: RepoVerifyPolicy,
) -> Result<RepoIndex> {
    if keyring.is_empty() {
        return Err(Error::PermissionDenied);
    }
    let db_signed = match sig_bytes {
        Some(sig) => {
            let _ = keyring.verify_detached(raw_db_bytes, sig, policy.now_unix_s)?;
            true
        }
        None if policy.require_db_sig => return Err(Error::PermissionDenied),
        None => false,
    };

    let packages = parse_arch_db_tar(repo_name, tar_bytes)?;
    if packages.is_empty() {
        return Err(Error::CorruptFrame);
    }
    // Every package entry MUST carry a syntactically valid, non-expired OpenPGP v4 signature
    // packet referencing a trusted issuer key. Note: when `db_signed == false` (official Arch
    // mirrors omit `.db.sig`), index metadata is issuer-checked only; full cryptographic
    // verification of each `%PGPSIG%` occurs when downloading the package archive.
    for pkg in &packages {
        let sig = parse_signature_packet(&pkg.pgpsig)?;
        let created = sig.created_unix_s.ok_or(Error::CorruptFrame)?;
        if policy.now_unix_s > 0 {
            if created > policy.now_unix_s.saturating_add(300) {
                return Err(Error::PermissionDenied);
            }
            if let Some(exp) = sig.expires_unix_s
                && policy.now_unix_s >= exp
            {
                return Err(Error::PermissionDenied);
            }
        }
        if !keyring.contains_issuer(sig.issuer_fingerprint.as_ref(), sig.issuer_key_id.as_ref()) {
            return Err(Error::PermissionDenied);
        }
    }

    Ok(RepoIndex {
        repo_name: repo_name.to_owned(),
        synced_at_unix_s: policy.now_unix_s,
        max_age_s: policy.max_age_s,
        db_sha256: sha256(raw_db_bytes),
        db_signed,
        packages,
    })
}

/// Rank-ordered, case-insensitive search across verified repository indexes.
pub fn search_packages<'a>(indices: &'a [RepoIndex], query: &str) -> Vec<&'a RepoPackage> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<(u8, &'a RepoPackage)> = Vec::new();
    for idx in indices {
        for pkg in &idx.packages {
            let name_lc = pkg.name.to_ascii_lowercase();
            let rank = if name_lc == q {
                0
            } else if name_lc.starts_with(&q) {
                1
            } else if name_lc.contains(&q) {
                2
            } else if pkg
                .provides
                .iter()
                .any(|p| p.to_ascii_lowercase().contains(&q))
            {
                3
            } else if pkg.desc.to_ascii_lowercase().contains(&q) {
                4
            } else {
                continue;
            };
            scored.push((rank, pkg));
        }
    }
    scored.sort_by(|(ra, a), (rb, b)| {
        ra.cmp(rb)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.repo.cmp(&b.repo))
    });
    scored.into_iter().map(|(_, p)| p).collect()
}

/// Atomic, CRC-32-verified local repository cache stored under `<store_root>/repo/<name>.idx`.
pub struct RepoCache {
    root: String,
}

impl RepoCache {
    pub fn new(store_root: impl Into<String>) -> Self {
        Self {
            root: store_root.into().trim_end_matches('/').to_owned(),
        }
    }

    pub fn index_path(&self, repo_name: &str) -> Result<String> {
        validate_repo_name(repo_name)?;
        Ok(format!("{}/repo/{repo_name}.idx", self.root))
    }

    pub fn save<P: Storage>(&self, pal: &mut P, index: &RepoIndex) -> Result<()> {
        let dir = format!("{}/repo", self.root);
        let _ = pal.create_dir(&self.root);
        let _ = pal.create_dir(&dir);
        let path = self.index_path(&index.repo_name)?;
        let bytes = encode_repo_index(index)?;
        pal.write_atomic(&path, &bytes)
    }

    pub fn load<P: Storage + Clock>(
        &self,
        pal: &P,
        repo_name: &str,
        allow_stale: bool,
    ) -> Result<RepoIndex> {
        let path = self.index_path(repo_name)?;
        let bytes = pal.read_file(&path)?;
        let index = decode_repo_index(&bytes)?;
        if index.repo_name != repo_name {
            return Err(Error::CorruptFrame);
        }
        let now_s = pal.now_wall_ns() / 1_000_000_000;
        if !allow_stale
            && index.max_age_s > 0
            && (now_s == 0
                || now_s < index.synced_at_unix_s.saturating_sub(300)
                || now_s > index.synced_at_unix_s.saturating_add(index.max_age_s))
        {
            return Err(Error::TimedOut);
        }
        Ok(index)
    }

    /// Fetch, cryptographically verify, and atomically persist a repository index.
    pub fn sync<P: Storage + Clock, T: RepoTransport>(
        &self,
        pal: &mut P,
        transport: &mut T,
        keyring: &Keyring,
        source: &RepoSource,
        max_age_s: u64,
    ) -> Result<RepoIndex> {
        validate_repo_name(&source.name)?;
        let raw_db = transport.fetch(&source.db_url)?;
        let sig_bytes = match &source.sig_url {
            Some(url) => match transport.fetch(url) {
                Ok(s) => Some(s),
                Err(Error::NotFound) if !source.require_db_sig => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let tar_bytes = transport.decompress_db(&raw_db)?;
        let now_s = pal.now_wall_ns() / 1_000_000_000;
        let index = verify_repo_db(
            keyring,
            &source.name,
            &raw_db,
            &tar_bytes,
            sig_bytes.as_deref(),
            RepoVerifyPolicy {
                require_db_sig: source.require_db_sig,
                now_unix_s: now_s,
                max_age_s,
            },
        )?;
        self.save(pal, &index)?;
        Ok(index)
    }
}

/// Encode a [`RepoIndex`] into deterministic `KRI1` binary format with trailing CRC-32.
pub fn encode_repo_index(index: &RepoIndex) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256 + index.packages.len() * 192);
    buf.extend_from_slice(&REPO_CACHE_MAGIC);
    buf.push(1); // schema version
    buf.push(u8::from(index.db_signed));
    buf.extend_from_slice(&index.synced_at_unix_s.to_le_bytes());
    buf.extend_from_slice(&index.max_age_s.to_le_bytes());
    buf.extend_from_slice(&index.db_sha256);
    put_str(&mut buf, &index.repo_name)?;
    let count = u32::try_from(index.packages.len()).map_err(|_| Error::InvalidInput)?;
    buf.extend_from_slice(&count.to_le_bytes());
    for p in &index.packages {
        put_str(&mut buf, &p.name)?;
        put_str(&mut buf, &p.version)?;
        put_str(&mut buf, &p.base)?;
        put_str(&mut buf, &p.desc)?;
        put_str(&mut buf, &p.filename)?;
        put_str(&mut buf, &p.arch)?;
        buf.extend_from_slice(&p.csize.to_le_bytes());
        buf.extend_from_slice(&p.isize.to_le_bytes());
        buf.extend_from_slice(&p.build_date.to_le_bytes());
        buf.extend_from_slice(&p.sha256);
        put_bytes(&mut buf, &p.pgpsig)?;
        put_str_list(&mut buf, &p.depends)?;
        put_str_list(&mut buf, &p.provides)?;
    }
    let csum = crc32(&buf);
    buf.extend_from_slice(&csum.to_le_bytes());
    Ok(buf)
}

/// Decode and CRC-32-verify a `KRI1` cached repository index.
pub fn decode_repo_index(raw: &[u8]) -> Result<RepoIndex> {
    if raw.len() < 4 + 2 + 8 + 8 + SHA256_LEN + 4 + 4 {
        return Err(Error::CorruptFrame);
    }
    let (body, csum_bytes) = raw.split_at(raw.len() - 4);
    let expected = u32::from_le_bytes([csum_bytes[0], csum_bytes[1], csum_bytes[2], csum_bytes[3]]);
    if crc32(body) != expected {
        return Err(Error::CorruptFrame);
    }
    if body[0..4] != REPO_CACHE_MAGIC || body[4] != 1 {
        return Err(Error::CorruptFrame);
    }
    let db_signed = match body[5] {
        0 => false,
        1 => true,
        _ => return Err(Error::CorruptFrame),
    };
    let mut pos = 6usize;
    let synced_at_unix_s = take_u64(body, &mut pos)?;
    let max_age_s = take_u64(body, &mut pos)?;
    let db_sha256 = take_sha256(body, &mut pos)?;
    let repo_name = take_str(body, &mut pos)?;
    validate_repo_name(&repo_name)?;
    let count = take_u32(body, &mut pos)? as usize;
    if count > MAX_REPO_PACKAGES {
        return Err(Error::CorruptFrame);
    }
    let mut packages = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let name = take_str(body, &mut pos)?;
        validate_pkg_name(&name)?;
        let version = take_str(body, &mut pos)?;
        if version.is_empty()
            || version.len() > 96
            || version.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(Error::CorruptFrame);
        }
        let base = take_str(body, &mut pos)?;
        let desc = take_str(body, &mut pos)?;
        let filename = take_str(body, &mut pos)?;
        validate_filename(&filename)?;
        let arch = take_str(body, &mut pos)?;
        let csize = take_u64(body, &mut pos)?;
        let isize = take_u64(body, &mut pos)?;
        let build_date = take_u64(body, &mut pos)?;
        let sha = take_sha256(body, &mut pos)?;
        let pgpsig = take_bytes(body, &mut pos)?;
        let depends = take_str_list(body, &mut pos)?;
        let provides = take_str_list(body, &mut pos)?;
        packages.push(RepoPackage {
            repo: repo_name.clone(),
            name,
            version,
            base,
            desc,
            filename,
            csize,
            isize,
            sha256: sha,
            pgpsig,
            depends,
            provides,
            build_date,
            arch,
        });
    }
    if pos != body.len() {
        return Err(Error::CorruptFrame);
    }
    Ok(RepoIndex {
        repo_name,
        synced_at_unix_s,
        max_age_s,
        db_sha256,
        db_signed,
        packages,
    })
}

fn put_bytes(buf: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| Error::InvalidInput)?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

fn put_str(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    put_bytes(buf, s.as_bytes())
}

fn put_str_list(buf: &mut Vec<u8>, list: &[String]) -> Result<()> {
    let len = u32::try_from(list.len()).map_err(|_| Error::InvalidInput)?;
    buf.extend_from_slice(&len.to_le_bytes());
    for item in list {
        put_str(buf, item)?;
    }
    Ok(())
}

fn take_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > buf.len() {
        return Err(Error::CorruptFrame);
    }
    let v = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn take_u64(buf: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos + 8 > buf.len() {
        return Err(Error::CorruptFrame);
    }
    let v = u64::from_le_bytes(
        buf[*pos..*pos + 8]
            .try_into()
            .map_err(|_| Error::CorruptFrame)?,
    );
    *pos += 8;
    Ok(v)
}

fn take_sha256(buf: &[u8], pos: &mut usize) -> Result<[u8; SHA256_LEN]> {
    if *pos + SHA256_LEN > buf.len() {
        return Err(Error::CorruptFrame);
    }
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(&buf[*pos..*pos + SHA256_LEN]);
    *pos += SHA256_LEN;
    Ok(out)
}

fn take_bytes(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let len = take_u32(buf, pos)? as usize;
    let end = pos.checked_add(len).ok_or(Error::CorruptFrame)?;
    if end > buf.len() {
        return Err(Error::CorruptFrame);
    }
    let out = buf[*pos..end].to_vec();
    *pos = end;
    Ok(out)
}

fn take_str(buf: &[u8], pos: &mut usize) -> Result<String> {
    let bytes = take_bytes(buf, pos)?;
    String::from_utf8(bytes).map_err(|_| Error::CorruptFrame)
}

fn take_str_list(buf: &[u8], pos: &mut usize) -> Result<Vec<String>> {
    let count = take_u32(buf, pos)? as usize;
    if count > 4096 {
        return Err(Error::CorruptFrame);
    }
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        out.push(take_str(buf, pos)?);
    }
    Ok(out)
}

/// Build a minimal valid POSIX `ustar` tar entry (useful for deterministic tests and tooling).
pub fn build_ustar_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: usize = hdr.iter().map(|&b| b as usize).sum();
        let csum_oct = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_oct.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.extend_from_slice(&vec![0u8; 512 - rem]);
        }
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

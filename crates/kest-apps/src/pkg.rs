//! Pure-Rust Arch package dependency resolution, cryptographic verification, hermetic tar
//! extraction, ELF64 `DT_NEEDED` closure auditing, and atomic store import.
//!
//! Zero `pacman`, zero Nix, zero AUR, zero third-party crates, `#![forbid(unsafe_code)]`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kest_pal::{Clock, Storage};
use kest_proto::{Error, Result};
use kest_store::{DataStore, MAX_FLUSH_INTERVAL_NS, SHA256_LEN, sha256, sha256_digest};

use crate::manifest::MAX_LAYERS_PER_APP;
use crate::pgp::{Keyring, VerifiedSignature};
use crate::repo::{RepoIndex, RepoPackage, RepoTransport, validate_pkg_name};

pub const MAX_PKG_EXTRACT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PKG_EXTRACT_FILES: usize = 4096;
pub const MAX_DEP_CLOSURE: usize = 128;

/// A single verified extracted file destined for an isolated content-addressed package store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedFile {
    pub rel_path: String,
    pub bytes: Vec<u8>,
    pub sha256: [u8; SHA256_LEN],
    pub executable: bool,
}

/// Extracted payload from a verified Arch `.pkg.tar.*` archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedPackage {
    pub pkg_name: String,
    pub version: String,
    pub bin_names: Vec<String>,
    pub files: Vec<ExtractedFile>,
}

/// Result of importing a resolved online package closure into the content-addressed store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedPackage {
    pub release: String,
    pub pkg_name: String,
    pub version: String,
    pub bin_name: String,
    pub files: Vec<ExtractedFile>,
    pub resolved_packages: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DepOp {
    Eq,
    Ge,
    Le,
    Gt,
    Lt,
}

/// Strip Arch version constraints (`>=`, `<=`, `=`, `>`, `<`) from a `DEPENDS`/`PROVIDES` entry.
pub fn strip_dep_version(spec: &str) -> &str {
    spec.split(['>', '<', '=']).next().unwrap_or(spec).trim()
}

fn parse_dep_spec(spec: &str) -> (&str, Option<(DepOp, &str)>) {
    for (tok, op) in [
        (">=", DepOp::Ge),
        ("<=", DepOp::Le),
        ("=", DepOp::Eq),
        (">", DepOp::Gt),
        ("<", DepOp::Lt),
    ] {
        if let Some((name, ver)) = spec.split_once(tok) {
            return (name.trim(), Some((op, ver.trim())));
        }
    }
    (spec.trim(), None)
}

fn split_epoch(v: &str) -> (u64, &str) {
    match v.split_once(':') {
        Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
            (e.parse::<u64>().unwrap_or(0), rest)
        }
        _ => (0, v),
    }
}

fn compare_arch_version(a: &str, b: &str) -> Ordering {
    let (ea, ra) = split_epoch(a);
    let (eb, rb) = split_epoch(b);
    let ord = ea.cmp(&eb);
    if ord != Ordering::Equal {
        return ord;
    }
    let mut ia = ra.split(['.', '-', '_']);
    let mut ib = rb.split(['.', '-', '_']);
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return ra.cmp(rb),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let c = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    _ => sa.cmp(sb),
                };
                if c != Ordering::Equal {
                    return c;
                }
            }
        }
    }
}

fn satisfies_constraint(provided: &str, op: DepOp, required: &str) -> bool {
    let cmp = compare_arch_version(provided, required);
    match op {
        DepOp::Eq => provided == required || cmp == Ordering::Equal,
        DepOp::Ge => cmp != Ordering::Less,
        DepOp::Le => cmp != Ordering::Greater,
        DepOp::Gt => cmp == Ordering::Greater,
        DepOp::Lt => cmp == Ordering::Less,
    }
}

/// Default base system package names already provided by Kest Core `/system`.
pub fn default_core_base_packages() -> BTreeSet<String> {
    [
        "glibc",
        "gcc-libs",
        "bash",
        "sh",
        "coreutils",
        "zlib",
        "zlib-ng",
        "zstd",
        "xz",
        "bzip2",
        "openssl",
        "ncurses",
        "readline",
        "pcre2",
        "curl",
        "ca-certificates",
        "ca-certificates-mozilla",
        "acl",
        "attr",
        "libcap",
        "libffi",
        "libidn2",
        "libnghttp2",
        "libnghttp3",
        "libngtcp2",
        "libpsl",
        "libssh2",
        "libunistring",
        "libxcrypt",
        "brotli",
        "keyutils",
        "krb5",
        "gmp",
        "gc",
        "guile",
        "file",
        "filesystem",
        "linux-api-headers",
        "tzdata",
        "iana-etc",
        "util-linux",
        "util-linux-libs",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Resolve transitive runtime dependencies for `target_spec` (`<name>` or `<name>@<version>`)
/// across verified `indices`, skipping dependencies already provided by `base_provided`.
/// Returns packages in dependency-first order (target package last).
pub fn resolve_dependencies<'a>(
    indices: &'a [RepoIndex],
    target_spec: &str,
    base_provided: &BTreeSet<String>,
) -> Result<Vec<&'a RepoPackage>> {
    let (target_name, target_ver) = match target_spec.split_once('@') {
        Some((n, v)) => (n, Some(v)),
        None => (target_spec, None),
    };
    validate_pkg_name(target_name)?;

    let mut by_name: BTreeMap<&str, Vec<&'a RepoPackage>> = BTreeMap::new();
    let mut by_provides: BTreeMap<&str, Vec<(&'a RepoPackage, Option<&'a str>)>> = BTreeMap::new();
    for idx in indices {
        for pkg in &idx.packages {
            by_name.entry(pkg.name.as_str()).or_default().push(pkg);
            for prov in &pkg.provides {
                let (pname, pver) = match prov.split_once('=') {
                    Some((n, v)) => (n.trim(), Some(v.trim())),
                    None => (strip_dep_version(prov), None),
                };
                if !pname.is_empty() {
                    by_provides.entry(pname).or_default().push((pkg, pver));
                }
            }
        }
    }

    let root_pkg = if let Some(ver) = target_ver {
        indices
            .iter()
            .flat_map(|i| i.packages.iter())
            .find(|p| p.name == target_name && p.version == ver)
            .ok_or(Error::NotFound)?
    } else {
        *by_name
            .get(target_name)
            .and_then(|v| v.first())
            .ok_or(Error::NotFound)?
    };

    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<&'a RepoPackage> = VecDeque::new();
    let mut order: Vec<&'a RepoPackage> = Vec::new();
    visited.insert(root_pkg.name.as_str());
    queue.push_back(root_pkg);

    while let Some(pkg) = queue.pop_front() {
        order.push(pkg);
        if order.len() > MAX_DEP_CLOSURE {
            return Err(Error::InvalidInput);
        }
        for raw_dep in &pkg.depends {
            let (dep_name, constraint) = parse_dep_spec(raw_dep);
            if dep_name.is_empty() || base_provided.contains(dep_name) {
                continue;
            }
            let dep_pkg = select_provider(&by_name, &by_provides, dep_name, constraint)?;
            if base_provided.contains(dep_pkg.name.as_str()) {
                continue;
            }
            if visited.insert(dep_pkg.name.as_str()) {
                queue.push_back(dep_pkg);
            }
        }
    }
    order.reverse();
    Ok(order)
}

fn select_provider<'a>(
    by_name: &BTreeMap<&str, Vec<&'a RepoPackage>>,
    by_provides: &BTreeMap<&str, Vec<(&'a RepoPackage, Option<&'a str>)>>,
    dep_name: &str,
    constraint: Option<(DepOp, &str)>,
) -> Result<&'a RepoPackage> {
    if let Some(cands) = by_name.get(dep_name) {
        if let Some((op, req)) = constraint {
            if let Some(&p) = cands
                .iter()
                .find(|p| satisfies_constraint(&p.version, op, req))
            {
                return Ok(p);
            }
        } else if let Some(&p) = cands.first() {
            return Ok(p);
        }
    }
    if let Some(cands) = by_provides.get(dep_name) {
        if let Some((op, req)) = constraint {
            if let Some(&(p, _)) = cands.iter().find(|(p, pver)| {
                let ver = pver.unwrap_or(p.version.as_str());
                satisfies_constraint(ver, op, req)
            }) {
                return Ok(p);
            }
        } else if let Some(&(p, _)) = cands.first() {
            return Ok(p);
        }
    }
    Err(Error::NotFound)
}

/// Strictly verify downloaded package archive bytes against BOTH `%SHA256SUM%` and `%PGPSIG%`.
pub fn verify_package_archive(
    keyring: &Keyring,
    pkg: &RepoPackage,
    archive_bytes: &[u8],
    now_unix_s: u64,
) -> Result<VerifiedSignature> {
    if sha256(archive_bytes) != pkg.sha256 {
        return Err(Error::CorruptFrame);
    }
    keyring.verify_detached(archive_bytes, &pkg.pgpsig, now_unix_s)
}

/// Parse `.PKGINFO` key-value lines and verify `pkgname` & `pkgver` match `pkg`.
fn parse_pkginfo_identity(bytes: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::CorruptFrame)?;
    let mut name = None;
    let mut ver = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "pkgname" => name = Some(v.trim().to_owned()),
                "pkgver" => ver = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    Ok((name, ver))
}

/// Extract executables (`usr/bin/*`), shared libraries (`usr/lib/*.so*`), and terminfo entries
/// (`usr/share/terminfo/*`) from an uncompressed Arch `.pkg.tar` archive.
///
/// Requires `.PKGINFO` inside the signed archive with `pkgname == pkg.name` and
/// `pkgver == pkg.version` to prevent package substitution or version spoofing under unsigned DBs.
pub fn extract_arch_pkg_tar(pkg: &RepoPackage, tar_bytes: &[u8]) -> Result<ExtractedPackage> {
    if tar_bytes.len() > MAX_PKG_EXTRACT_BYTES || !tar_bytes.len().is_multiple_of(512) {
        return Err(Error::CorruptFrame);
    }
    let mut regular_files: BTreeMap<String, (Vec<u8>, bool)> = BTreeMap::new();
    let mut symlinks: Vec<(String, String)> = Vec::new();
    let mut hardlinks: Vec<(String, String)> = Vec::new();
    let mut pkginfo_name: Option<String> = None;
    let mut pkginfo_ver: Option<String> = None;
    let mut total_extracted = 0usize;
    let mut entry_count = 0usize;
    let mut offset = 0usize;
    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;

    while offset + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[offset..offset + 512];
        offset += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_checksum(hdr)?;
        let mode = parse_octal(&hdr[100..108])?;
        let size = parse_octal(&hdr[124..136])?;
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
            let (p, l) = parse_pax_headers(body)?;
            pax_path = p;
            pax_link = l;
            continue;
        }
        let name = match pax_path.take() {
            Some(p) => p,
            None => parse_header_path(hdr)?,
        };
        let linkname = match pax_link.take() {
            Some(l) => l,
            None => parse_header_str(&hdr[157..257])?.to_owned(),
        };

        let clean = name.strip_prefix("./").unwrap_or(&name);
        if clean.starts_with('/')
            || clean.contains('\\')
            || clean.contains('\0')
            || clean.split('/').any(|s| s == ".." || s == ".")
        {
            return Err(Error::CorruptFrame);
        }
        // Reject device nodes, FIFOs, and setuid/setgid binaries.
        if matches!(typeflag, b'3' | b'4' | b'6') || (mode & 0o6000) != 0 {
            return Err(Error::CorruptFrame);
        }
        if clean == ".PKGINFO" && (typeflag == 0 || typeflag == b'0') {
            if body.len() > 64 * 1024 {
                return Err(Error::CorruptFrame);
            }
            let (n, v) = parse_pkginfo_identity(body)?;
            pkginfo_name = n;
            pkginfo_ver = v;
            continue;
        }
        if clean.starts_with('.') || typeflag == b'5' {
            continue;
        }
        entry_count = entry_count.checked_add(1).ok_or(Error::CorruptFrame)?;
        if entry_count > MAX_PKG_EXTRACT_FILES {
            return Err(Error::CorruptFrame);
        }
        if typeflag == b'1' {
            let target = linkname.strip_prefix("./").unwrap_or(&linkname);
            if target.is_empty()
                || target.starts_with('/')
                || target.contains('\\')
                || target.contains('\0')
                || target.split('/').any(|s| s == ".." || s == ".")
            {
                return Err(Error::CorruptFrame);
            }
            hardlinks.push((clean.to_owned(), target.to_owned()));
            continue;
        }
        if typeflag == b'2' {
            if linkname.contains('\\') || linkname.contains('\0') {
                return Err(Error::CorruptFrame);
            }
            if linkname.is_empty() || linkname.starts_with('/') {
                continue;
            }
            symlinks.push((clean.to_owned(), linkname));
            continue;
        }
        if typeflag != 0 && typeflag != b'0' {
            continue;
        }
        total_extracted = total_extracted
            .checked_add(body.len())
            .ok_or(Error::CorruptFrame)?;
        if total_extracted > MAX_PKG_EXTRACT_BYTES || regular_files.len() >= MAX_PKG_EXTRACT_FILES {
            return Err(Error::CorruptFrame);
        }
        regular_files.insert(clean.to_owned(), (body.to_vec(), (mode & 0o111) != 0));
    }

    // Fail closed if signed archive metadata disagrees with repo index metadata.
    if pkginfo_name.as_deref() != Some(pkg.name.as_str())
        || pkginfo_ver.as_deref() != Some(pkg.version.as_str())
    {
        return Err(Error::CorruptFrame);
    }

    let mut out_files: BTreeMap<String, ExtractedFile> = BTreeMap::new();
    let mut bin_names: BTreeSet<String> = BTreeSet::new();
    let mut materialized_bytes = 0usize;

    let mut insert_materialized = |rel: String, bytes: &[u8], exec_flag: bool| -> Result<()> {
        if out_files.contains_key(&rel) {
            return Ok(());
        }
        materialized_bytes = materialized_bytes
            .checked_add(bytes.len())
            .ok_or(Error::CorruptFrame)?;
        if materialized_bytes > MAX_PKG_EXTRACT_BYTES || out_files.len() >= MAX_PKG_EXTRACT_FILES {
            return Err(Error::CorruptFrame);
        }
        if exec_flag {
            bin_names.insert(rel.clone());
        }
        out_files.insert(
            rel.clone(),
            ExtractedFile {
                rel_path: rel,
                bytes: bytes.to_vec(),
                sha256: sha256(bytes),
                executable: exec_flag,
            },
        );
        Ok(())
    };

    for (path, (bytes, is_exec)) in &regular_files {
        if let Some((rel, exec_flag)) = map_pkg_file_path(path, *is_exec) {
            insert_materialized(rel, bytes, exec_flag)?;
        }
    }
    for (link_path, target) in &hardlinks {
        if let Some((bytes, is_exec)) = regular_files.get(target)
            && let Some((rel, exec_flag)) = map_pkg_file_path(link_path, *is_exec)
        {
            insert_materialized(rel, bytes, exec_flag)?;
        }
    }
    for (link_path, target) in &symlinks {
        let Some(resolved) = resolve_tar_symlink(link_path, target, &regular_files, &symlinks)
        else {
            continue;
        };
        if let Some((bytes, is_exec)) = regular_files.get(&resolved)
            && let Some((rel, exec_flag)) = map_pkg_file_path(link_path, *is_exec)
        {
            insert_materialized(rel, bytes, exec_flag)?;
        }
    }

    Ok(ExtractedPackage {
        pkg_name: pkg.name.clone(),
        version: pkg.version.clone(),
        bin_names: bin_names.into_iter().collect(),
        files: out_files.into_values().collect(),
    })
}

/// Map an Arch archive path under `usr/` into Kest's isolated per-package relative layout.
fn map_pkg_file_path(path: &str, is_exec: bool) -> Option<(String, bool)> {
    if let Some(bin) = path.strip_prefix("usr/bin/") {
        if !bin.is_empty() && !bin.contains('/') && is_safe_segment(bin) && is_exec {
            return Some((bin.to_owned(), true));
        }
        return None;
    }
    if let Some(lib) = path.strip_prefix("usr/lib/") {
        if !lib.is_empty()
            && !lib.contains('/')
            && is_safe_segment(lib)
            && (lib.ends_with(".so") || lib.contains(".so."))
        {
            return Some((lib.to_owned(), false));
        }
        return None;
    }
    if let Some(ti) = path.strip_prefix("usr/share/terminfo/") {
        let parts: Vec<&str> = ti.split('/').collect();
        if parts.len() == 2 && is_safe_segment(parts[0]) && is_safe_segment(parts[1]) {
            return Some((format!("{}/{}", parts[0], parts[1]), false));
        }
    }
    None
}

fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

fn validate_catalog_token(s: &str, max_len: usize, allow_colon: bool) -> Result<()> {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.len() > max_len
        || !s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-' | b'+')
                || (allow_colon && b == b':')
        })
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn resolve_tar_symlink(
    link_path: &str,
    target: &str,
    files: &BTreeMap<String, (Vec<u8>, bool)>,
    symlinks: &[(String, String)],
) -> Option<String> {
    let mut cur_path = link_path.to_owned();
    let mut cur_target = target.to_owned();
    for _ in 0..8 {
        let mut stack: Vec<&str> = cur_path.split('/').collect();
        stack.pop();
        for seg in cur_target.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    stack.pop()?;
                }
                s => stack.push(s),
            }
        }
        let candidate = stack.join("/");
        if files.contains_key(&candidate) {
            return Some(candidate);
        }
        if let Some((_, next_t)) = symlinks.iter().find(|(lp, _)| lp == &candidate) {
            cur_path = candidate;
            cur_target = next_t.clone();
        } else {
            return None;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Pure-Rust ELF64 Little-Endian `DT_NEEDED` Parser & Closure Auditor
// ---------------------------------------------------------------------------

/// Extract all `DT_NEEDED` shared-library sonames from an ELF64 little-endian binary/library.
/// Returns `Ok(Vec::new())` for non-ELF files (such as shell scripts or terminfo data).
pub fn parse_elf64_needed(bytes: &[u8]) -> Result<Vec<String>> {
    if bytes.len() < 4 || &bytes[0..4] != b"\x7fELF" {
        return Ok(Vec::new());
    }
    if bytes.len() < 64 || bytes[4] != 2 || bytes[5] != 1 {
        return Err(Error::CorruptFrame);
    }
    let e_phoff = usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| Error::CorruptFrame)?;
    let e_phentsize = read_u16_le(bytes, 54)? as usize;
    let e_phnum = read_u16_le(bytes, 56)? as usize;
    if e_phnum == 0 {
        return Ok(Vec::new());
    }
    if e_phentsize < 56 || e_phnum > 128 {
        return Err(Error::CorruptFrame);
    }

    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic_range: Option<(usize, usize)> = None;
    for idx in 0..e_phnum {
        let off = e_phoff
            .checked_add(idx.checked_mul(e_phentsize).ok_or(Error::CorruptFrame)?)
            .ok_or(Error::CorruptFrame)?;
        if off.checked_add(56).is_none_or(|e| e > bytes.len()) {
            return Err(Error::CorruptFrame);
        }
        let p_type = read_u32_le(bytes, off)?;
        let p_offset = read_u64_le(bytes, off + 8)?;
        let p_vaddr = read_u64_le(bytes, off + 16)?;
        let p_filesz = read_u64_le(bytes, off + 32)?;
        if p_type == 1 {
            loads.push((p_vaddr, p_filesz, p_offset));
        } else if p_type == 2 {
            let start = usize::try_from(p_offset).map_err(|_| Error::CorruptFrame)?;
            let len = usize::try_from(p_filesz).map_err(|_| Error::CorruptFrame)?;
            if start.checked_add(len).is_none_or(|e| e > bytes.len()) {
                return Err(Error::CorruptFrame);
            }
            dynamic_range = Some((start, len));
        }
    }

    let Some((dyn_off, dyn_len)) = dynamic_range else {
        return Ok(Vec::new());
    };
    let dyn_end = dyn_off.checked_add(dyn_len).ok_or(Error::CorruptFrame)?;

    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<u64> = None;
    let mut needed_offsets: Vec<u64> = Vec::new();
    let mut pos = dyn_off;
    while pos.checked_add(16).is_some_and(|e| e <= dyn_end) {
        let tag = read_u64_le(bytes, pos)?;
        let val = read_u64_le(bytes, pos + 8)?;
        pos += 16;
        match tag {
            0 => break,
            1 => needed_offsets.push(val),
            5 => strtab_vaddr = Some(val),
            10 => strsz = Some(val),
            _ => {}
        }
    }
    if needed_offsets.is_empty() {
        return Ok(Vec::new());
    }
    let strtab_va = strtab_vaddr.ok_or(Error::CorruptFrame)?;
    let strtab_len_u64 = strsz.ok_or(Error::CorruptFrame)?;
    let strtab_len = usize::try_from(strtab_len_u64).map_err(|_| Error::CorruptFrame)?;
    let strtab_off =
        vaddr_range_to_offset(&loads, strtab_va, strtab_len_u64).ok_or(Error::CorruptFrame)?;
    let strtab_end = strtab_off
        .checked_add(strtab_len)
        .ok_or(Error::CorruptFrame)?;
    if strtab_end > bytes.len() {
        return Err(Error::CorruptFrame);
    }
    let strtab = &bytes[strtab_off..strtab_end];

    let mut out = Vec::with_capacity(needed_offsets.len());
    for noff in needed_offsets {
        let start = usize::try_from(noff).map_err(|_| Error::CorruptFrame)?;
        if start >= strtab.len() {
            return Err(Error::CorruptFrame);
        }
        let nul = strtab[start..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::CorruptFrame)?;
        let soname =
            std::str::from_utf8(&strtab[start..start + nul]).map_err(|_| Error::CorruptFrame)?;
        if !soname.is_empty() {
            out.push(soname.to_owned());
        }
    }
    Ok(out)
}

fn vaddr_range_to_offset(loads: &[(u64, u64, u64)], va: u64, len: u64) -> Option<usize> {
    let va_end = va.checked_add(len)?;
    for &(vaddr, filesz, offset) in loads {
        let seg_end = vaddr.checked_add(filesz)?;
        if va >= vaddr && va_end <= seg_end {
            let file_off = offset.checked_add(va - vaddr)?;
            file_off.checked_add(len)?;
            return usize::try_from(file_off).ok();
        }
    }
    None
}

/// Audit 100% of ELF64 `DT_NEEDED` dependencies across `files` against `base_sonames` + bundle `.so`s.
/// Returns a sorted list of any missing sonames (empty means closure is complete).
pub fn audit_elf_closure(
    files: &[ExtractedFile],
    base_sonames: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let mut provided: BTreeSet<&str> = base_sonames.iter().map(String::as_str).collect();
    for f in files {
        if !f.rel_path.contains('/') && (f.rel_path.ends_with(".so") || f.rel_path.contains(".so."))
        {
            provided.insert(f.rel_path.as_str());
        }
    }
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for f in files {
        for needed in parse_elf64_needed(&f.bytes)? {
            if !provided.contains(needed.as_str()) {
                missing.insert(needed);
            }
        }
    }
    Ok(missing.into_iter().collect())
}

/// Parameters for [`import_online_package`].
pub struct ImportRequest<'a> {
    pub indices: &'a [RepoIndex],
    pub mirror_base: &'a str,
    pub store_root: &'a str,
    pub target_spec: &'a str,
    pub base_packages: &'a BTreeSet<String>,
    pub base_sonames: &'a BTreeSet<String>,
}

/// Download, cryptographically verify (SHA-256 + OpenPGP v4), extract, ELF-audit, and atomically
/// import a resolved Arch package closure into `<store_root>/store/sha256` & `imported/manifest.tsv`.
pub fn import_online_package<P: Storage + Clock, T: RepoTransport>(
    pal: &mut P,
    transport: &mut T,
    keyring: &Keyring,
    req: &ImportRequest<'_>,
) -> Result<ImportedPackage> {
    let closure = resolve_dependencies(req.indices, req.target_spec, req.base_packages)?;
    let target_pkg = *closure.last().ok_or(Error::NotFound)?;
    validate_catalog_token(&target_pkg.name, 64, false)?;
    validate_catalog_token(&target_pkg.version, 96, true)?;
    let now_s = pal.now_wall_ns() / 1_000_000_000;
    let base_url = req.mirror_base.trim_end_matches('/');

    let mut merged_files: BTreeMap<String, ExtractedFile> = BTreeMap::new();
    let mut target_bins: Vec<String> = Vec::new();
    let mut resolved_names: Vec<String> = Vec::with_capacity(closure.len());

    for pkg in &closure {
        let url = format!("{base_url}/{}/os/x86_64/{}", pkg.repo, pkg.filename);
        let raw_archive = transport.fetch(&url)?;
        verify_package_archive(keyring, pkg, &raw_archive, now_s)?;
        let tar_bytes = transport.decompress_db(&raw_archive)?;
        let extracted = extract_arch_pkg_tar(pkg, &tar_bytes)?;
        let is_target = pkg.name == target_pkg.name && pkg.version == target_pkg.version;
        if is_target {
            target_bins = extracted.bin_names;
        }
        for f in extracted.files {
            if is_target {
                merged_files.insert(f.rel_path.clone(), f);
            } else if !f.executable {
                merged_files.entry(f.rel_path.clone()).or_insert(f);
            }
        }
        resolved_names.push(format!("{}@{}", pkg.name, pkg.version));
    }

    let files: Vec<ExtractedFile> = merged_files.into_values().collect();
    if target_bins.is_empty() || files.is_empty() || files.len() > MAX_LAYERS_PER_APP {
        return Err(Error::InvalidInput);
    }
    let bin_name = target_bins
        .iter()
        .find(|b| b.as_str() == target_pkg.name.as_str())
        .or_else(|| target_bins.first())
        .cloned()
        .ok_or(Error::InvalidInput)?;
    validate_catalog_token(&bin_name, 64, false)?;
    for f in &files {
        if f.rel_path.is_empty()
            || f.rel_path.starts_with('/')
            || f.rel_path.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || f.rel_path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(Error::InvalidInput);
        }
    }

    let missing_libs = audit_elf_closure(&files, req.base_sonames)?;
    if !missing_libs.is_empty() {
        return Err(Error::NotFound);
    }

    // Store all verified blobs via DataStore::put_blob (heals bitrot, confirms durability).
    let root = req.store_root.trim_end_matches('/');
    let _ = pal.create_dir(root);
    let _ = pal.create_dir(&format!("{root}/store"));
    let _ = pal.create_dir(&format!("{root}/store/sha256"));
    let _ = pal.create_dir(&format!("{root}/imported"));
    let data_store = DataStore::open(pal, root, MAX_FLUSH_INTERVAL_NS)?;
    for f in &files {
        data_store.put_blob(pal, &f.bytes)?;
    }

    let release = format!("{}@{}", target_pkg.name, target_pkg.version);
    let manifest_path = format!("{root}/imported/manifest.tsv");
    let existing = match pal.read_file(&manifest_path) {
        Ok(bytes) => String::from_utf8(bytes).map_err(|_| Error::CorruptFrame)?,
        Err(Error::NotFound) => String::from("# release\tbin\trel_path\tsha256\texec\n"),
        Err(err) => return Err(err),
    };

    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with(&format!("{release}\t"))
        })
        .map(String::from)
        .collect();
    if lines.is_empty() || !lines[0].starts_with('#') {
        lines.insert(0, String::from("# release\tbin\trel_path\tsha256\texec"));
    }
    for f in &files {
        let hex = sha256_digest(&f.bytes).to_hex();
        let exec = if f.executable { "1" } else { "0" };
        lines.push(format!(
            "{release}\t{bin_name}\t{}\t{hex}\t{exec}",
            f.rel_path
        ));
    }
    let rendered = format!("{}\n", lines.join("\n"));
    pal.write_atomic(&manifest_path, rendered.as_bytes())?;

    Ok(ImportedPackage {
        release,
        pkg_name: target_pkg.name.clone(),
        version: target_pkg.version.clone(),
        bin_name,
        files,
        resolved_packages: resolved_names,
    })
}

fn read_u16_le(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        b.get(off..off + 2)
            .ok_or(Error::CorruptFrame)?
            .try_into()
            .map_err(|_| Error::CorruptFrame)?,
    ))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(off..off + 4)
            .ok_or(Error::CorruptFrame)?
            .try_into()
            .map_err(|_| Error::CorruptFrame)?,
    ))
}

fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(off..off + 8)
            .ok_or(Error::CorruptFrame)?
            .try_into()
            .map_err(|_| Error::CorruptFrame)?,
    ))
}

fn verify_tar_checksum(hdr: &[u8]) -> Result<()> {
    let expected = parse_octal(&hdr[148..156])?;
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

fn parse_octal(field: &[u8]) -> Result<usize> {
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

fn parse_header_str(field: &[u8]) -> Result<&str> {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..len]).map_err(|_| Error::CorruptFrame)
}

fn parse_header_path(hdr: &[u8]) -> Result<String> {
    let name = parse_header_str(&hdr[0..100])?;
    let prefix = parse_header_str(&hdr[345..500])?;
    if prefix.is_empty() {
        Ok(name.to_owned())
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

fn parse_pax_headers(body: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let mut pos = 0usize;
    let mut path = None;
    let mut link = None;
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
            path = Some(
                std::str::from_utf8(val)
                    .map_err(|_| Error::CorruptFrame)?
                    .to_owned(),
            );
        } else if let Some(val) = kv.strip_prefix(b"linkpath=") {
            link = Some(
                std::str::from_utf8(val)
                    .map_err(|_| Error::CorruptFrame)?
                    .to_owned(),
            );
        }
        pos = end;
    }
    Ok((path, link))
}

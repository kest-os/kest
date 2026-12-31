//! Application manifests, permissions, and deterministic CRC-32 binary codec.

use kest_proto::{Error, Result, crc32};
use kest_store::SHA256_LEN;

pub const MANIFEST_MAGIC: [u8; 4] = *b"KAM1";
pub const INDEX_MAGIC: [u8; 4] = *b"KAI1";
pub const MAX_LAYERS_PER_APP: usize = 255;
pub const MAX_EXTRA_PATHS: usize = 16;
pub const MAX_VERSION_LEN: usize = 32;
pub const MAX_DISPLAY_NAME_LEN: usize = 64;
pub const MAX_REL_PATH_LEN: usize = 256;

/// Application execution category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AppKind {
    /// Sandboxed desktop application (profile-isolated, never sees `~/.ssh`).
    Desktop = 1,
    /// Native developer workspace (`kest dev`) with explicit project-tree access.
    DevWorkspace = 2,
}

impl AppKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Desktop),
            2 => Some(Self::DevWorkspace),
            _ => None,
        }
    }
}

/// Declarative capability permissions requested by an application.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppPermissions {
    pub network: bool,
    pub gpu: bool,
    pub audio: bool,
    pub wayland: bool,
    pub extra_read_paths: Vec<String>,
    pub extra_write_paths: Vec<String>,
}

impl AppPermissions {
    pub fn desktop_browser() -> Self {
        Self {
            network: true,
            gpu: true,
            audio: true,
            wayland: true,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.extra_read_paths.len() > MAX_EXTRA_PATHS
            || self.extra_write_paths.len() > MAX_EXTRA_PATHS
        {
            return Err(Error::InvalidInput);
        }
        for p in self
            .extra_read_paths
            .iter()
            .chain(self.extra_write_paths.iter())
        {
            validate_abs_non_root_path(p)?;
        }
        Ok(())
    }
}

/// Content-addressed file layer belonging to an installed application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerEntry {
    pub rel_path: String,
    pub sha256: [u8; SHA256_LEN],
    pub size: u64,
    pub executable: bool,
}

/// Metadata supplied when installing an application bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInstallSpec {
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub entrypoint: String,
    pub kind: AppKind,
    pub permissions: AppPermissions,
    pub uid: u32,
    pub gid: u32,
}

/// Persisted manifest for an installed application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppManifest {
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub entrypoint: String,
    pub kind: AppKind,
    pub permissions: AppPermissions,
    pub layers: Vec<LayerEntry>,
    pub uid: u32,
    pub gid: u32,
}

impl AppManifest {
    pub fn validate(&self) -> Result<()> {
        validate_app_id(&self.id)?;
        validate_version(&self.version)?;
        validate_display_name(&self.display_name)?;
        validate_rel_path(&self.entrypoint)?;
        self.permissions.validate()?;
        if self.uid == 0 || self.gid == 0 || self.uid == u32::MAX || self.gid == u32::MAX {
            return Err(Error::InvalidInput);
        }
        if self.layers.is_empty() || self.layers.len() > MAX_LAYERS_PER_APP {
            return Err(Error::InvalidInput);
        }
        let mut saw_entry = false;
        for layer in &self.layers {
            validate_rel_path(&layer.rel_path)?;
            if layer.rel_path == self.entrypoint {
                if !layer.executable {
                    return Err(Error::InvalidInput);
                }
                saw_entry = true;
            }
        }
        if !saw_entry {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    pub fn entrypoint_layer(&self) -> Option<&LayerEntry> {
        self.layers.iter().find(|l| l.rel_path == self.entrypoint)
    }
}

pub fn validate_app_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 {
        return Err(Error::InvalidInput);
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidInput);
    }
    if id.starts_with('.') || id.contains("..") {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub fn validate_version(version: &str) -> Result<()> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return Err(Error::InvalidInput);
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub(crate) fn validate_display_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_DISPLAY_NAME_LEN {
        return Err(Error::InvalidInput);
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub(crate) fn validate_rel_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > MAX_REL_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.as_bytes().contains(&0)
    {
        return Err(Error::InvalidInput);
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::InvalidInput);
        }
    }
    Ok(())
}

pub(crate) fn validate_abs_non_root_path(path: &str) -> Result<()> {
    if path.len() < 2
        || path.len() > MAX_REL_PATH_LEN
        || !path.starts_with('/')
        || path.as_bytes().contains(&0)
    {
        return Err(Error::InvalidInput);
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::InvalidInput);
        }
    }
    Ok(())
}

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u16::try_from(s.len()).map_err(|_| Error::InvalidInput)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_str<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a str> {
    if pos.checked_add(2).is_none_or(|e| e > buf.len()) {
        return Err(Error::CorruptFrame);
    }
    let len = u16::from_le_bytes([buf[*pos], buf[*pos + 1]]) as usize;
    *pos += 2;
    if pos.checked_add(len).is_none_or(|e| e > buf.len()) {
        return Err(Error::CorruptFrame);
    }
    let s = core::str::from_utf8(&buf[*pos..*pos + len]).map_err(|_| Error::CorruptFrame)?;
    *pos += len;
    Ok(s)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= buf.len() {
        return Err(Error::CorruptFrame);
    }
    let v = buf[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    if pos.checked_add(4).is_none_or(|e| e > buf.len()) {
        return Err(Error::CorruptFrame);
    }
    let v = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64> {
    if pos.checked_add(8).is_none_or(|e| e > buf.len()) {
        return Err(Error::CorruptFrame);
    }
    let v = u64::from_le_bytes([
        buf[*pos],
        buf[*pos + 1],
        buf[*pos + 2],
        buf[*pos + 3],
        buf[*pos + 4],
        buf[*pos + 5],
        buf[*pos + 6],
        buf[*pos + 7],
    ]);
    *pos += 8;
    Ok(v)
}

/// Encode an [`AppManifest`] into a CRC-32 protected binary frame (`KAM1`).
pub fn encode_manifest(m: &AppManifest) -> Result<Vec<u8>> {
    m.validate()?;
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&MANIFEST_MAGIC);
    encode_manifest_body(m, &mut out)?;
    let sum = crc32(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    Ok(out)
}

pub(crate) fn encode_manifest_body(m: &AppManifest, out: &mut Vec<u8>) -> Result<()> {
    push_str(out, &m.id)?;
    push_str(out, &m.version)?;
    push_str(out, &m.display_name)?;
    push_str(out, &m.entrypoint)?;
    out.push(m.kind as u8);
    let perm_bits = (u8::from(m.permissions.network))
        | (u8::from(m.permissions.gpu) << 1)
        | (u8::from(m.permissions.audio) << 2)
        | (u8::from(m.permissions.wayland) << 3);
    out.push(perm_bits);
    out.extend_from_slice(&m.uid.to_le_bytes());
    out.extend_from_slice(&m.gid.to_le_bytes());

    out.push(m.permissions.extra_read_paths.len() as u8);
    for p in &m.permissions.extra_read_paths {
        push_str(out, p)?;
    }
    out.push(m.permissions.extra_write_paths.len() as u8);
    for p in &m.permissions.extra_write_paths {
        push_str(out, p)?;
    }

    out.push(m.layers.len() as u8);
    for l in &m.layers {
        push_str(out, &l.rel_path)?;
        out.extend_from_slice(&l.sha256);
        out.extend_from_slice(&l.size.to_le_bytes());
        out.push(u8::from(l.executable));
    }
    Ok(())
}

/// Decode a CRC-32 protected [`AppManifest`] binary frame (`KAM1`).
pub fn decode_manifest(buf: &[u8]) -> Result<AppManifest> {
    if buf.len() < 8 || buf[0..4] != MANIFEST_MAGIC {
        return Err(Error::CorruptFrame);
    }
    let payload_end = buf.len() - 4;
    let expected = u32::from_le_bytes([
        buf[payload_end],
        buf[payload_end + 1],
        buf[payload_end + 2],
        buf[payload_end + 3],
    ]);
    if crc32(&buf[..payload_end]) != expected {
        return Err(Error::CorruptFrame);
    }
    let mut pos = 4;
    let m = decode_manifest_body(&buf[..payload_end], &mut pos)?;
    if pos != payload_end {
        return Err(Error::CorruptFrame);
    }
    m.validate().map_err(|_| Error::CorruptFrame)?;
    Ok(m)
}

pub(crate) fn decode_manifest_body(buf: &[u8], pos: &mut usize) -> Result<AppManifest> {
    let id = read_str(buf, pos)?.to_owned();
    let version = read_str(buf, pos)?.to_owned();
    let display_name = read_str(buf, pos)?.to_owned();
    let entrypoint = read_str(buf, pos)?.to_owned();
    let kind = AppKind::from_u8(read_u8(buf, pos)?).ok_or(Error::CorruptFrame)?;
    let perm_bits = read_u8(buf, pos)?;
    let uid = read_u32(buf, pos)?;
    let gid = read_u32(buf, pos)?;

    let r_count = read_u8(buf, pos)? as usize;
    if r_count > MAX_EXTRA_PATHS {
        return Err(Error::CorruptFrame);
    }
    let mut extra_read_paths = Vec::with_capacity(r_count);
    for _ in 0..r_count {
        extra_read_paths.push(read_str(buf, pos)?.to_owned());
    }

    let w_count = read_u8(buf, pos)? as usize;
    if w_count > MAX_EXTRA_PATHS {
        return Err(Error::CorruptFrame);
    }
    let mut extra_write_paths = Vec::with_capacity(w_count);
    for _ in 0..w_count {
        extra_write_paths.push(read_str(buf, pos)?.to_owned());
    }

    let l_count = read_u8(buf, pos)? as usize;
    if l_count == 0 || l_count > MAX_LAYERS_PER_APP {
        return Err(Error::CorruptFrame);
    }
    let mut layers = Vec::with_capacity(l_count);
    for _ in 0..l_count {
        let rel_path = read_str(buf, pos)?.to_owned();
        if pos.checked_add(SHA256_LEN).is_none_or(|e| e > buf.len()) {
            return Err(Error::CorruptFrame);
        }
        let mut sha = [0u8; SHA256_LEN];
        sha.copy_from_slice(&buf[*pos..*pos + SHA256_LEN]);
        *pos += SHA256_LEN;
        let size = read_u64(buf, pos)?;
        let executable = match read_u8(buf, pos)? {
            0 => false,
            1 => true,
            _ => return Err(Error::CorruptFrame),
        };
        layers.push(LayerEntry {
            rel_path,
            sha256: sha,
            size,
            executable,
        });
    }

    Ok(AppManifest {
        id,
        version,
        display_name,
        entrypoint,
        kind,
        permissions: AppPermissions {
            network: (perm_bits & 1) != 0,
            gpu: (perm_bits & 2) != 0,
            audio: (perm_bits & 4) != 0,
            wayland: (perm_bits & 8) != 0,
            extra_read_paths,
            extra_write_paths,
        },
        layers,
        uid,
        gid,
    })
}

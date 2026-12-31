//! Online signed Arch repository sync (`kest repo sync`) and search (`kest search`).

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;

use kest_apps::{
    DEFAULT_INDEX_MAX_AGE_S, Keyring, MAX_DB_TAR_BYTES, RepoCache, RepoIndex, RepoSource,
    RepoTransport, search_packages,
};
use kest_pal::LinuxPal;
use kest_proto::{Error, Result};

use crate::profile::{Catalog, CliResult, catalog_dir, user_root};

const DEFAULT_MIRROR: &str = "https://geo.mirror.pkgbuild.com";
const DEFAULT_CA_BUNDLE: &str = "/usr/share/ca-bundle.crt";
const DEFAULT_KEYRING: &str = "/usr/share/kest/archlinux.gpg";
const REPO_NAMES: [&str; 2] = ["core", "extra"];

/// Strictly validate repository URLs: HTTPS only, or `http://(127.0.0.1|localhost):<port>/...`
/// when `allow_localhost_http` is enabled (rejecting `@` authority spoofing & control chars).
pub fn is_repo_url_allowed(url: &str, allow_localhost_http: bool) -> bool {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'@') {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let host = rest.split('/').next().unwrap_or("");
        return !host.is_empty() && !host.starts_with('.');
    }
    if !allow_localhost_http {
        return false;
    }
    let Some(rest) = url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| url.strip_prefix("http://localhost:"))
    else {
        return false;
    };
    let port = rest.split('/').next().unwrap_or("");
    !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
}

/// Decompress gzip bytes via `/usr/bin/gzip -dc` with a writer thread (preventing 64 KB pipe
/// deadlock) and a hard `max_bytes` read cap (preventing gzip-bomb OOM).
pub fn decompress_gzip_bounded(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    if raw.len() > max_bytes {
        return Err(Error::CorruptFrame);
    }
    if !raw.starts_with(&[0x1f, 0x8b]) {
        return Ok(raw.to_vec());
    }
    let mut child = Command::new("/usr/bin/gzip")
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Unavailable)?;
    let mut stdin = child.stdin.take().ok_or(Error::Io)?;
    let stdout = child.stdout.take().ok_or(Error::Io)?;
    let input = raw.to_vec();
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });

    let mut out = Vec::new();
    let read_res = stdout
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out);
    if read_res.is_err() || out.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writer.join();
        return Err(Error::CorruptFrame);
    }
    let status = child.wait().map_err(|_| Error::Io)?;
    let _ = writer.join();
    if !status.success() {
        return Err(Error::CorruptFrame);
    }
    Ok(out)
}

struct CurlTransport {
    ca_bundle: String,
    allow_localhost_http: bool,
}

impl CurlTransport {
    fn from_env() -> Self {
        Self {
            ca_bundle: env::var("SSL_CERT_FILE")
                .unwrap_or_else(|_| String::from(DEFAULT_CA_BUNDLE)),
            allow_localhost_http: env::var("KEST_REPO_ALLOW_LOCALHOST_HTTP").as_deref() == Ok("1"),
        }
    }
}

impl RepoTransport for CurlTransport {
    fn fetch(&mut self, url: &str) -> Result<Vec<u8>> {
        if !is_repo_url_allowed(url, self.allow_localhost_http) {
            return Err(Error::PermissionDenied);
        }
        let mut cmd = Command::new("/usr/bin/curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs",
            "5",
            "--globoff",
            "--max-time",
            "30",
            "--max-filesize",
            "67108864",
            "--write-out",
            "\n%{http_code}",
        ]);
        if url.starts_with("https://") {
            cmd.args([
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--cacert",
                &self.ca_bundle,
            ]);
        } else {
            cmd.args(["--proto", "=http", "--proto-redir", "=http"]);
        }
        cmd.args(["--", url]);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd.spawn().map_err(|_| Error::Unavailable)?;
        let stdout = child.stdout.take().ok_or(Error::Io)?;
        let cap = MAX_DB_TAR_BYTES.saturating_add(64);
        let mut raw = Vec::new();
        let read_res = stdout
            .take((cap as u64).saturating_add(1))
            .read_to_end(&mut raw);
        if read_res.is_err() || raw.len() > cap {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::CorruptFrame);
        }
        let status = child.wait().map_err(|_| Error::Io)?;
        if !status.success() {
            return Err(Error::Unavailable);
        }
        let split = raw
            .iter()
            .rposition(|&b| b == b'\n')
            .ok_or(Error::Unavailable)?;
        let code = std::str::from_utf8(&raw[split + 1..]).unwrap_or("").trim();
        match code {
            "200" => Ok(raw[..split].to_vec()),
            "404" => Err(Error::NotFound),
            _ => Err(Error::Unavailable),
        }
    }

    fn decompress_db(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        decompress_gzip_bounded(raw, MAX_DB_TAR_BYTES)
    }
}

pub fn repo_cache_root() -> PathBuf {
    if let Ok(p) = env::var("KEST_REPO_CACHE")
        && !p.is_empty()
    {
        let pb = PathBuf::from(p);
        if pb.is_absolute() {
            return pb;
        }
        if let Ok(cwd) = env::current_dir() {
            return cwd.join(pb);
        }
        return pb;
    }
    user_root()
}

/// Parse `kest search` arguments into `(query, offline, force_sync)`.
pub fn parse_search_args(args: &[&str]) -> CliResult<(String, bool, bool)> {
    let mut offline = false;
    let mut force_sync = false;
    let mut terms = Vec::new();
    for &arg in args {
        match arg {
            "--offline" => offline = true,
            "--sync" => force_sync = true,
            "-h" | "--help" => {
                return Err(String::from(
                    "usage: kest search [--offline|--sync] <query>",
                ));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{s}'")),
            s => terms.push(s),
        }
    }
    if offline && force_sync {
        return Err(String::from("--offline and --sync cannot be combined"));
    }
    let query = terms.join(" ").trim().to_owned();
    if query.is_empty() {
        return Err(String::from(
            "usage: kest search [--offline|--sync] <query>",
        ));
    }
    Ok((query, offline, force_sync))
}

fn load_keyring() -> CliResult<Keyring> {
    let path = env::var("KEST_KEYRING").unwrap_or_else(|_| String::from(DEFAULT_KEYRING));
    let bytes = fs::read(&path).map_err(|e| format!("read keyring {path}: {e}"))?;
    let kr =
        Keyring::from_openpgp_bytes(&bytes).map_err(|e| format!("parse keyring {path}: {e}"))?;
    if kr.is_empty() {
        return Err(format!("keyring {path} contains no supported v4 keys"));
    }
    Ok(kr)
}

fn configured_sources() -> CliResult<Vec<RepoSource>> {
    let mirror = env::var("KEST_REPO_MIRROR").unwrap_or_else(|_| String::from(DEFAULT_MIRROR));
    let require_sig = env::var("KEST_REPO_REQUIRE_DB_SIG").as_deref() == Ok("1");
    let base = mirror.trim_end_matches('/');
    let mut out = Vec::new();
    for name in REPO_NAMES {
        let mut src = if base.starts_with("https://") {
            RepoSource::arch_official(name, base).map_err(|e| format!("repo source {name}: {e}"))?
        } else {
            RepoSource::signed_custom(
                name,
                &format!("{base}/{name}/os/x86_64/{name}.db"),
                &format!("{base}/{name}/os/x86_64/{name}.db.sig"),
            )
            .map_err(|e| format!("repo source {name}: {e}"))?
        };
        if require_sig {
            src.require_db_sig = true;
        }
        out.push(src);
    }
    Ok(out)
}

pub fn run_repo_sync() -> CliResult<Vec<RepoIndex>> {
    let keyring = load_keyring()?;
    let sources = configured_sources()?;
    let root = repo_cache_root();
    let root_str = root
        .to_str()
        .ok_or_else(|| String::from("non-UTF8 cache path"))?;
    let cache = RepoCache::new(root_str);
    let mut pal = LinuxPal::default();
    let mut transport = CurlTransport::from_env();
    let mut synced = Vec::new();
    for src in &sources {
        let idx = cache
            .sync(
                &mut pal,
                &mut transport,
                &keyring,
                src,
                DEFAULT_INDEX_MAX_AGE_S,
            )
            .map_err(|e| format!("sync {}: {e}", src.name))?;
        let note = if idx.db_signed {
            "db_signed=true"
        } else {
            "db_signed=false; issuer-checked only"
        };
        println!(
            "{}: {} packages indexed ({note})",
            idx.repo_name,
            idx.packages.len()
        );
        synced.push(idx);
    }
    Ok(synced)
}

pub fn run_search(args: &[&str]) -> CliResult<()> {
    let (q, offline, force_sync) = parse_search_args(args)?;
    let root = repo_cache_root();
    let root_str = root
        .to_str()
        .ok_or_else(|| String::from("non-UTF8 cache path"))?;
    let cache = RepoCache::new(root_str);
    let pal = LinuxPal::default();

    let mut indices = Vec::new();
    if force_sync {
        indices = run_repo_sync()?;
    } else {
        for name in REPO_NAMES {
            match cache.load(&pal, name, offline) {
                Ok(idx) => indices.push(idx),
                Err(Error::NotFound) => {}
                Err(Error::TimedOut) => {
                    return Err(format!(
                        "cached index '{name}' expired; run `kest repo sync` or `kest search --offline {q}`"
                    ));
                }
                Err(e) => return Err(format!("cached index '{name}' invalid: {e}")),
            }
        }
    }

    let mut hits = 0usize;
    let q_lc = q.to_ascii_lowercase();
    let cat_dir = catalog_dir();
    if cat_dir.join("manifest.tsv").exists() {
        let cat = Catalog::load(&cat_dir)?;
        for rel in cat.releases() {
            if rel.to_ascii_lowercase().contains(&q_lc) {
                println!("catalog/{rel}  (bundled offline tool)");
                hits += 1;
            }
        }
    }
    for pkg in search_packages(&indices, &q) {
        println!("{}/{} {}  {}", pkg.repo, pkg.name, pkg.version, pkg.desc);
        hits += 1;
    }
    if hits == 0 {
        let hint = if indices.is_empty() {
            " (no synced online index yet; run `kest repo sync`)"
        } else {
            ""
        };
        println!("No packages matching '{q}'{hint}");
    }
    Ok(())
}

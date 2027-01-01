"""Deterministic GPG-signed local HTTPS Arch repository server for KVM e2e tests.

Zero third-party Python dependencies (Python 3.11+ standard library + host `gpg`/`openssl`).
Serves authentic OpenPGP v4 GPG-signed `core.db`/`extra.db` + `.db.sig` and `.pkg.tar.gz`
archives over TLS so booted Kest Core KVM guests exercise the exact production HTTPS +
OpenPGP v4 + ELF64 DT_NEEDED + transactional generation store pipeline end-to-end.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import functools
import gzip
import hashlib
import http.server
import io
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import threading
from typing import Any

DETERMINISTIC_MTIME = 1_700_000_000


@dataclass(frozen=True)
class MockPackageSpec:
    repo: str
    name: str
    version: str
    desc: str
    files: tuple[tuple[str, bytes, int], ...]
    symlinks: tuple[tuple[str, str], ...] = ()
    depends: tuple[str, ...] = ()
    provides: tuple[str, ...] = ()
    tamper_served_archive: bool = False
    corrupt_signature: bool = False


@dataclass(frozen=True)
class BuiltMockPackage:
    spec: MockPackageSpec
    filename: str
    archive_bytes: bytes
    served_bytes: bytes
    sha256_hex: str
    pgpsig_b64: str
    installed_size: int


def _require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"Required host tool '{name}' not found in PATH (zero silent skips)")
    return path


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_arch_pkg_tar_gz(spec: MockPackageSpec) -> tuple[bytes, int]:
    """Build a deterministic POSIX ustar `.pkg.tar.gz` with authentic `.PKGINFO`."""
    buf = io.BytesIO()
    pkginfo = (
        f"pkgname = {spec.name}\n"
        f"pkgbase = {spec.name}\n"
        f"pkgver = {spec.version}\n"
        f"pkgdesc = {spec.desc}\n"
        f"arch = x86_64\n"
    ).encode("utf-8")

    installed_size = 0
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        ti = tarfile.TarInfo(".PKGINFO")
        ti.size = len(pkginfo)
        ti.mode = 0o644
        ti.mtime = DETERMINISTIC_MTIME
        ti.uid = 0
        ti.gid = 0
        tf.addfile(ti, io.BytesIO(pkginfo))

        for rel_path, content, mode in sorted(spec.files, key=lambda x: x[0]):
            info = tarfile.TarInfo(rel_path)
            info.size = len(content)
            info.mode = mode
            info.mtime = DETERMINISTIC_MTIME
            info.uid = 0
            info.gid = 0
            tf.addfile(info, io.BytesIO(content))
            installed_size += len(content)

        for link_path, target in sorted(spec.symlinks, key=lambda x: x[0]):
            info = tarfile.TarInfo(link_path)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            info.mode = 0o777
            info.mtime = DETERMINISTIC_MTIME
            info.uid = 0
            info.gid = 0
            tf.addfile(info)

    gz = gzip.compress(buf.getvalue(), compresslevel=6, mtime=0)
    return gz, installed_size


def _format_desc(pkg: BuiltMockPackage) -> bytes:
    lines = [
        "%FILENAME%",
        pkg.filename,
        "",
        "%NAME%",
        pkg.spec.name,
        "",
        "%BASE%",
        pkg.spec.name,
        "",
        "%VERSION%",
        pkg.spec.version,
        "",
        "%DESC%",
        pkg.spec.desc,
        "",
        "%CSIZE%",
        str(len(pkg.archive_bytes)),
        "",
        "%ISIZE%",
        str(pkg.installed_size),
        "",
        "%SHA256SUM%",
        pkg.sha256_hex,
        "",
        "%PGPSIG%",
        pkg.pgpsig_b64,
        "",
        "%ARCH%",
        "x86_64",
        "",
        "%BUILDDATE%",
        str(DETERMINISTIC_MTIME),
        "",
    ]
    if pkg.spec.depends:
        lines.append("%DEPENDS%")
        lines.extend(pkg.spec.depends)
        lines.append("")
    if pkg.spec.provides:
        lines.append("%PROVIDES%")
        lines.extend(pkg.spec.provides)
        lines.append("")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_arch_repo_db_tar_gz(packages: list[BuiltMockPackage]) -> bytes:
    """Build a deterministic POSIX ustar Arch `.db` archive (gzip-compressed)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for pkg in sorted(packages, key=lambda p: (p.spec.name, p.spec.version)):
            desc = _format_desc(pkg)
            entry_path = f"{pkg.spec.name}-{pkg.spec.version}/desc"
            ti = tarfile.TarInfo(entry_path)
            ti.size = len(desc)
            ti.mode = 0o644
            ti.mtime = DETERMINISTIC_MTIME
            ti.uid = 0
            ti.gid = 0
            tf.addfile(ti, io.BytesIO(desc))
    return gzip.compress(buf.getvalue(), compresslevel=6, mtime=0)


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _TlsThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer performing TLS handshakes per worker thread with timeout."""

    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler: Any, ssl_ctx: ssl.SSLContext):
        self._ssl_ctx = ssl_ctx
        super().__init__(server_address, handler)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        tls_sock = None
        try:
            request.settimeout(10.0)
            tls_sock = self._ssl_ctx.wrap_socket(
                request, server_side=True, do_handshake_on_connect=False
            )
            tls_sock.do_handshake()
            self.finish_request(tls_sock, client_address)
        except (ssl.SSLError, OSError):
            return
        finally:
            self.shutdown_request(tls_sock if tls_sock is not None else request)


def _gpg_base_args(gpg_bin: str) -> list[str]:
    return [
        gpg_bin,
        "--options",
        "/dev/null",
        "--batch",
        "--no-emit-version",
        "--no-comments",
    ]


def _create_ephemeral_gpg_key(gpg_bin: str, gnupg_dir: Path, uid: str) -> tuple[dict[str, str], str]:
    gnupg_dir.mkdir(mode=0o700, exist_ok=True)
    gpg_env = dict(os.environ, GNUPGHOME=str(gnupg_dir), LC_ALL="C")
    gen = subprocess.run(
        [
            *_gpg_base_args(gpg_bin),
            "--passphrase",
            "",
            "--pinentry-mode",
            "loopback",
            "--quick-generate-key",
            uid,
            "ed25519",
            "sign",
            "never",
        ],
        env=gpg_env,
        capture_output=True,
        check=False,
    )
    if gen.returncode != 0:
        raise RuntimeError(
            f"gpg keygen failed ({gen.returncode}): {gen.stderr.decode(errors='replace')}"
        )
    exp = subprocess.run(
        [*_gpg_base_args(gpg_bin), "--armor", "--export"],
        env=gpg_env,
        capture_output=True,
        check=False,
    )
    if exp.returncode != 0 or b"BEGIN PGP PUBLIC KEY BLOCK" not in exp.stdout:
        raise RuntimeError("gpg --armor --export produced no public key")
    return gpg_env, exp.stdout.decode("ascii")


def _kill_gpg_daemons(gnupg_dir: Path) -> None:
    gpgconf = shutil.which("gpgconf")
    if not gpgconf:
        return
    try:
        subprocess.run(
            [gpgconf, "--homedir", str(gnupg_dir), "--kill", "all"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except Exception:
        pass


class SignedMockArchRepo:
    """Context manager serving an ephemeral GPG-signed HTTPS Arch `core`/`extra` mirror."""

    def __init__(self, *, jq_elf: bytes, libjq_elf: bytes, onig_elf: bytes) -> None:
        self._jq_elf = jq_elf
        self._libjq_elf = libjq_elf
        self._onig_elf = onig_elf
        self._tmp: Path | None = None
        self._gnupg_dirs: list[Path] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._started: bool = False
        self.port: int = 0
        self.ca_pem: str = ""
        self.keyring_armored: str = ""
        self.untrusted_keyring_armored: str = ""

    @property
    def guest_mirror_url(self) -> str:
        return f"https://10.0.2.2:{self.port}"

    @property
    def host_mirror_url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def _gpg_sign(self, gpg_bin: str, gpg_env: dict[str, str], payload: bytes) -> bytes:
        proc = subprocess.run(
            [
                *_gpg_base_args(gpg_bin),
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--digest-algo",
                "SHA512",
                "--detach-sign",
            ],
            input=payload,
            env=gpg_env,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(
                f"gpg detach-sign failed ({proc.returncode}): {proc.stderr.decode(errors='replace')}"
            )
        return proc.stdout

    def __enter__(self) -> SignedMockArchRepo:
        gpg_bin = _require_tool("gpg")
        openssl_bin = _require_tool("openssl")

        # Keep temp dir path short so GnuPG AF_UNIX sockets stay well under Linux's 108-byte limit.
        base_tmp = Path(tempfile.gettempdir())
        if len(str(base_tmp)) > 48 and Path("/tmp").is_dir():
            base_tmp = Path("/tmp")
        tmp = Path(tempfile.mkdtemp(prefix="kmr-", dir=str(base_tmp)))
        self._tmp = tmp

        try:
            # 1. Generate trusted and untrusted ephemeral OpenPGP v4 Ed25519 keypairs.
            trusted_dir = tmp / "g1"
            untrusted_dir = tmp / "g2"
            self._gnupg_dirs.extend([trusted_dir, untrusted_dir])
            trusted_env, self.keyring_armored = _create_ephemeral_gpg_key(
                gpg_bin, trusted_dir, "Kest Mock Repo Builder <mock@kest.local>"
            )
            untrusted_env, self.untrusted_keyring_armored = _create_ephemeral_gpg_key(
                gpg_bin, untrusted_dir, "Untrusted Attacker <evil@kest.local>"
            )

            # 2. Build and sign mock `core` + `extra` packages and repo databases.
            specs = [
                MockPackageSpec(
                    repo="core",
                    name="glibc",
                    version="2.43-1",
                    desc="GNU C Library (base)",
                    files=(("usr/lib/libc.so.6", b"base-stub", 0o755),),
                ),
                MockPackageSpec(
                    repo="extra",
                    name="mocklib",
                    version="1.0.0-1",
                    desc="Signed online regex shared library",
                    files=(("usr/lib/libonig.so.5.5.0", self._onig_elf, 0o755),),
                    symlinks=(("usr/lib/libonig.so.5", "libonig.so.5.5.0"),),
                    depends=("glibc",),
                    provides=("libonig.so=5-64",),
                ),
                MockPackageSpec(
                    repo="extra",
                    name="onlinejq",
                    version="1.8.2-1",
                    desc="Signed online JSON processor",
                    files=(
                        ("usr/bin/onlinejq", self._jq_elf, 0o755),
                        ("usr/lib/libjq.so.1.0.4", self._libjq_elf, 0o755),
                    ),
                    symlinks=(("usr/lib/libjq.so.1", "libjq.so.1.0.4"),),
                    depends=("glibc", "mocklib>=1.0.0"),
                ),
                MockPackageSpec(
                    repo="extra",
                    name="mockhello",
                    version="1.0.0-1",
                    desc="Signed online greeting tool",
                    files=(("usr/bin/mockhello", b"#!/bin/sh\necho MOCKHELLO_OK\n", 0o755),),
                    depends=("bash",),
                ),
                MockPackageSpec(
                    repo="extra",
                    name="badpkg",
                    version="1.0.0-1",
                    desc="Intentionally tampered archive (SHA-256 mismatch)",
                    files=(("usr/bin/badpkg", b"#!/bin/sh\necho SHOULD_NEVER_RUN\n", 0o755),),
                    depends=("bash",),
                    tamper_served_archive=True,
                ),
                MockPackageSpec(
                    repo="extra",
                    name="badsigpkg",
                    version="1.0.0-1",
                    desc="Matching SHA-256 and trusted issuer but corrupted Ed25519 signature",
                    files=(("usr/bin/badsigpkg", b"#!/bin/sh\necho SHOULD_NEVER_RUN\n", 0o755),),
                    depends=("bash",),
                    corrupt_signature=True,
                ),
                MockPackageSpec(
                    repo="extra",
                    name="missingdep",
                    version="1.0.0-1",
                    desc="Validly signed ELF64 missing libjq.so.1 (ELF closure reject)",
                    files=(("usr/bin/missingdep", self._jq_elf, 0o755),),
                    depends=("glibc",),
                ),
            ]

            www = tmp / "www"
            by_repo: dict[str, list[BuiltMockPackage]] = {"core": [], "extra": []}
            for spec in specs:
                archive, isize = build_arch_pkg_tar_gz(spec)
                sig = bytearray(self._gpg_sign(gpg_bin, trusted_env, archive))
                if spec.corrupt_signature:
                    # Flip 1 bit in the trailing Ed25519 S scalar while preserving issuer & hash16.
                    sig[-1] ^= 0x01
                served = bytearray(archive)
                if spec.tamper_served_archive:
                    served[-1] ^= 0xFF
                filename = f"{spec.name}-{spec.version}-x86_64.pkg.tar.gz"
                built = BuiltMockPackage(
                    spec=spec,
                    filename=filename,
                    archive_bytes=archive,
                    served_bytes=bytes(served),
                    sha256_hex=_sha256_hex(archive),
                    pgpsig_b64=base64.b64encode(bytes(sig)).decode("ascii"),
                    installed_size=isize,
                )
                by_repo[spec.repo].append(built)
                repo_dir = www / spec.repo / "os" / "x86_64"
                repo_dir.mkdir(parents=True, exist_ok=True)
                (repo_dir / filename).write_bytes(built.served_bytes)

            for repo_name, pkgs in by_repo.items():
                repo_dir = www / repo_name / "os" / "x86_64"
                repo_dir.mkdir(parents=True, exist_ok=True)
                db_bytes = build_arch_repo_db_tar_gz(pkgs)
                db_sig = self._gpg_sign(gpg_bin, trusted_env, db_bytes)
                (repo_dir / f"{repo_name}.db").write_bytes(db_bytes)
                (repo_dir / f"{repo_name}.db.sig").write_bytes(db_sig)

            # 3. Generate ephemeral ECDSA TLS cert for QEMU host gateway (10.0.2.2) + localhost.
            # Cert is generated BEFORE offline guest staging boots (~1-2s), avoiding NotBefore skew.
            cert_path = tmp / "server.crt"
            key_path = tmp / "server.key"
            tls = subprocess.run(
                [
                    openssl_bin,
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-days",
                    "2",
                    "-subj",
                    "/CN=10.0.2.2",
                    "-addext",
                    "subjectAltName=IP:10.0.2.2,IP:127.0.0.1",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                ],
                capture_output=True,
                check=False,
            )
            if tls.returncode != 0 or not cert_path.is_file():
                raise RuntimeError(
                    f"openssl cert gen failed ({tls.returncode}): {tls.stderr.decode(errors='replace')}"
                )
            self.ca_pem = cert_path.read_text(encoding="ascii")

            # 4. Start HTTPS server on ephemeral loopback port (per-thread TLS handshake).
            handler = functools.partial(_QuietHandler, directory=str(www))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            server = _TlsThreadingHTTPServer(("127.0.0.1", 0), handler, ctx)
            self._server = server
            self.port = int(server.server_address[1])
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            self._thread = thread
            thread.start()
            self._started = True
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if self._server is not None and self._started:
                try:
                    self._server.shutdown()
                except Exception:
                    pass
            if self._server is not None:
                try:
                    self._server.server_close()
                except Exception:
                    pass
                self._server = None
            if self._thread is not None and self._started:
                self._thread.join(timeout=5)
            self._thread = None
            self._started = False
        finally:
            try:
                for gdir in self._gnupg_dirs:
                    _kill_gpg_daemons(gdir)
                self._gnupg_dirs.clear()
            finally:
                if self._tmp is not None:
                    shutil.rmtree(self._tmp, ignore_errors=True)
                    self._tmp = None

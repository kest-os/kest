"""Reproducible Kest Core 0.1 builder, runner, KVM release verifier, and packager (`./kest core`).

Zero third-party Python dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from typing import Any

import common
import mock_repo
import tier2
import tier2_phase1

MANIFEST_REL = Path("packages/core.json")
LAUNCHER_REL = Path("tools/kest/core_launcher.py")
MUSL_TARGET = "x86_64-unknown-linux-musl"

_DT_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")

_INPUTRC = """\
set enable-bracketed-paste off
"\\e[A": previous-history
"\\e[B": next-history
"\\e[C": forward-char
"\\e[D": backward-char
"\\e[H": beginning-of-line
"\\e[F": end-of-line
"\\e[1~": beginning-of-line
"\\e[4~": end-of-line
"\\e[3~": delete-char
"""

_RELEASE_README_TEMPLATE = """\
# Kest Core {version}

A clean, fast, reproducible x86-64 Linux/KVM developer operating system.
Ten zero-dependency Rust core crates behind a single platform boundary (`kest-pal`),
our pure-Rust BPF `sched_ext` scheduler (`kest_scx`), immutable read-only EROFS `/system`,
persistent `/data`, transactional `kest-state` configuration, and content-addressed tool profiles.

## Start

Requires x86-64 Linux with `/dev/kvm`, Python 3.9+, QEMU (`qemu-system-x86_64` with PC firmware
and user networking), and a UTF-8 terminal (512 MiB guest RAM + space for two 256 MiB data disks).

```sh
sha256sum -c kest-core-{version}-x86_64.tar.gz.sha256
tar xzf kest-core-{version}-x86_64.tar.gz
cd kest-core-{version}-x86_64
./kest
```

Run `kest poweroff` inside the guest — or press **Ctrl+]** at the prompt — to flush `/data`,
save your home disk atomically, and power off.

## Try a Real Project

```sh
git -c advice.detachedHead=false clone --depth 1 --revision=f2632c6d9ed25272987471cdb8b70395c2460bdb https://github.com/kokke/tiny-regex-c.git project
cd project
make CC=cc && ./tests/test1
edit +16,5 tests/test1.c
```

## Explore Native Kest Core Commands

```sh
kest version            # OS version
kest diag               # Live PID 1, sched_ext, RAM, network & profile status
kest net                # Live pure-Rust DHCPv4 IPv4, gateway & DNS
kest sched              # Show or live-switch scheduler: kest sched eevdf | kest sched scx
kest get editor         # Transactional kest-state preference (nano | ed)
kest set editor ed      # Atomic CRC-32 + fsync setting update
kest available          # Bundled versioned tools in the offline catalog
kest install jq         # Multi-package atomic generation install
kest install nano@9.2   # Pin an earlier version
kest update nano        # Upgrade to latest catalog version
kest rollback           # Atomic rollback (preserves /data files and kest-state)
kest verify             # SHA-256 + execute bit + launcher verification
kest poweroff           # Clean PID 1 flush, unmount & ACPI poweroff
```

## Host Launcher Options

| Command | Effect |
| --- | --- |
| `./kest` | Persistent home (`~/.local/share/kest/core-0.1/home.ext4`) with networking |
| `./kest --offline` | Same saved home with no virtual NIC |
| `./kest --fresh` | Empty disposable home |
| `./kest --trial` | Boot against a copy of your saved home and discard changes on exit |
| `./kest --exec 'CMD'` | Run one command non-interactively, save on clean exit, return exit code |

## Licensing & Sources

Kest userspace crates are dual-licensed under `MIT OR Apache-2.0`. This release also bundles
the pinned Linux `{kernel_version}` kernel (`GPL-2.0-only`) and pinned upstream POSIX/developer
packages verified by SHA-256 and Arch Linux maintainer GPG signatures. See `source/NOTICES.md`,
`source/inputs.json`, and `source/licenses/` for full provenance and GPL corresponding source details.
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(root: Path) -> dict[str, Any]:
    path = root / MANIFEST_REL
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        raise RuntimeError(f"Unsupported packages/core.json schema: {data.get('schema')!r}")
    return data


def _find_keyring() -> Path:
    for cand in (
        Path("/etc/pacman.d/gnupg/pubring.gpg"),
        Path("/usr/share/pacman/keyrings/archlinux.gpg"),
    ):
        if cand.is_file():
            return cand
    raise RuntimeError("Arch Linux GPG keyring not found (expected /etc/pacman.d/gnupg/pubring.gpg)")


def _package_cache_dirs() -> list[Path]:
    primary = Path(os.environ.get("KEST_CACHE_DIR") or (Path.home() / ".cache/kest")) / "packages"
    return [
        primary,
        Path("/var/cache/pacman/pkg"),
        Path.home() / ".cache/kest/core-lab",
    ]


def resolve_verified_package(
    name: str,
    pin: dict[str, Any],
    mirrors: list[str],
    keyring: Path,
) -> Path:
    """Locate (or download) a pinned package and strictly verify both SHA-256 and GPG signature."""
    filename = pin["file"]
    expected_sha = pin["sha256"]
    sig_bytes = base64.b64decode(pin["signature"])

    pkg_path: Path | None = None
    for d in _package_cache_dirs():
        cand = d / filename
        if cand.is_file():
            pkg_path = cand
            break

    if pkg_path is None:
        cache_dir = _package_cache_dirs()[0]
        cache_dir.mkdir(parents=True, exist_ok=True)
        pkgbase = pin["pkgbase"]
        first = pkgbase[0]
        dest = cache_dir / filename
        tmp_dest = cache_dir / f".{filename}.{os.getpid()}.tmp"
        last_err: Exception | None = None
        for tpl in mirrors:
            url = tpl.format(first=first, pkgbase=pkgbase, file=filename)
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "kest-core-builder/0.1"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    tmp_dest.write_bytes(resp.read())
                if sha256_file(tmp_dest) == expected_sha:
                    tmp_dest.replace(dest)
                    pkg_path = dest
                    break
                tmp_dest.unlink(missing_ok=True)
            except Exception as exc:
                last_err = exc
                tmp_dest.unlink(missing_ok=True)
        if pkg_path is None:
            raise RuntimeError(f"Failed to fetch verified package {name} ({filename}): {last_err}")

    actual_sha = sha256_file(pkg_path)
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"SHA-256 mismatch for {name} ({pkg_path}): expected {expected_sha}, got {actual_sha}"
        )

    ver = subprocess.run(
        ["gpgv", "--keyring", str(keyring), "-", str(pkg_path)],
        input=sig_bytes,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=False,
    )
    if ver.returncode != 0:
        raise RuntimeError(
            f"GPG signature verification failed for {name} ({pkg_path}): "
            f"{ver.stderr.decode(errors='replace').strip()}"
        )
    return pkg_path


def _extract_ca_bundle(usr_dir: Path) -> None:
    """Build `/usr/share/ca-bundle.crt` deterministically from pinned `mozilla.trust.p11-kit`.

    Parses `[p11-kit-object-v1]` objects directly in pure Python so extraction is
    100% host-distro-independent and never reads host CA trust directories.
    """
    policy_path = usr_dir / "share/ca-certificates/trust-source/mozilla.trust.p11-kit"
    if not policy_path.is_file():
        raise RuntimeError("Missing pinned mozilla.trust.p11-kit")

    text = policy_path.read_text(encoding="utf-8")
    # DER-encoded OID 1.3.6.1.5.5.7.3.1 (id-kp-serverAuth) inside p11-kit percent-encoded value.
    server_auth_oid = "%06%08%2b%06%01%05%05%07%03%01"
    certs: list[tuple[str, dict[str, str], str]] = []
    eku_server_auth: dict[str, bool] = {}

    for block in text.split("[p11-kit-object-v1]")[1:]:
        kv: dict[str, str] = {}
        pem_lines: list[str] = []
        in_pem = False
        for raw in block.splitlines():
            ln = raw.strip()
            if not ln:
                continue
            if ln.startswith("-----BEGIN "):
                in_pem = True
                pem_lines.append(ln)
            elif in_pem:
                pem_lines.append(ln)
                if ln.startswith("-----END "):
                    in_pem = False
            elif not ln.startswith("#") and ":" in ln:
                k, v = ln.split(":", 1)
                kv[k.strip()] = v.strip()
        label = kv.get("label", "")
        pem = "\n".join(pem_lines)
        if "BEGIN CERTIFICATE" in pem:
            certs.append((label, kv, pem))
        elif kv.get("class") == "x-certificate-extension" and kv.get("object-id") == "2.5.29.37":
            eku_server_auth[label] = server_auth_oid in kv.get("value", "").lower()

    out_chunks: list[str] = []
    for label, kv, pem in certs:
        if kv.get("x-distrusted") == "true" or kv.get("trusted") != "true":
            continue
        if label in eku_server_auth and not eku_server_auth[label]:
            continue
        clean_label = label.strip('"')
        out_chunks.append(f"# {clean_label}\n{pem}\n")

    if len(out_chunks) < 50:
        raise RuntimeError(f"Generated ca-bundle.crt has unexpectedly few certs: {len(out_chunks)}")
    bundle_path = usr_dir / "share/ca-bundle.crt"
    bundle_path.write_text("\n".join(out_chunks), encoding="utf-8")
    shutil.rmtree(usr_dir / "share/ca-certificates")


def _elf_needed(path: Path) -> list[str]:
    if not path.is_file() or path.is_symlink():
        return []
    with path.open("rb") as f:
        if f.read(4) != b"\x7fELF":
            return []
    proc = subprocess.run(
        ["readelf", "-d", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return _DT_NEEDED_RE.findall(proc.stdout)


def verify_elf_closure(
    usr_dir: Path,
    catalog_packages: list[tuple[str, set[str], list[Path]]],
) -> dict[str, int]:
    """Ensure every ELF binary/library in `/system/usr` and every catalog package resolves all DT_NEEDED libs."""
    base_libs = {p.name for p in (usr_dir / "lib").iterdir()}
    checked_base = 0
    missing: list[str] = []

    for sub in ("bin", "lib", "lib/git-core", "lib/tcc"):
        d = usr_dir / sub
        if not d.is_dir():
            continue
        for item in sorted(d.iterdir()):
            needed = _elf_needed(item)
            if not needed:
                continue
            checked_base += 1
            for lib in needed:
                if lib not in base_libs:
                    missing.append(f"base:{item.relative_to(usr_dir)} -> {lib}")

    checked_catalog = 0
    for rel_name, local_names, elf_paths in catalog_packages:
        avail = base_libs | local_names
        for path in elf_paths:
            needed = _elf_needed(path)
            if not needed:
                continue
            checked_catalog += 1
            for lib in needed:
                if lib not in avail:
                    missing.append(f"catalog:{rel_name}/{path.name} -> {lib}")

    if missing:
        raise RuntimeError("Missing ELF DT_NEEDED libraries:\n  " + "\n  ".join(missing))
    return {"base_elfs": checked_base, "catalog_elfs": checked_catalog}


def build_core_rust_binaries(root: Path, work_dir: Path) -> dict[str, Path]:
    """Build deterministic static musl `kest-init`, `kest`, and `kest-install` with zero host path leaks."""
    env = common.toolchain_env()
    sysroot = subprocess.check_output(
        ["rustc", "--print", "sysroot"], env=env, text=True
    ).strip()

    bwrap = shutil.which("bwrap")
    rustflags = "\x1f".join(
        [
            "-D", "warnings",
            f"--remap-path-prefix={sysroot}=/rust",
            "--remap-path-prefix=/build/src=/kest",
            f"--remap-path-prefix={root}=/kest",
            f"--remap-path-prefix={work_dir}=/build",
        ]
    )

    if bwrap:
        # Copy clean workspace sources into /build/src inside work_dir for identical paths across builds.
        src_copy = work_dir / "src"
        src_copy.mkdir(parents=True, exist_ok=True)
        for item in ("Cargo.toml", "Cargo.lock", ".cargo"):
            s = root / item
            if s.is_dir():
                shutil.copytree(s, src_copy / item)
            elif s.is_file():
                shutil.copyfile(s, src_copy / item)
        shutil.copytree(root / "crates", src_copy / "crates")
        target_dir = work_dir / "target"
        target_dir.mkdir(parents=True, exist_ok=True)
        (work_dir / "cargo").mkdir(parents=True, exist_ok=True)

        cmd = [
            bwrap,
            "--die-with-parent",
            "--unshare-all",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", sysroot, "/rust",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64",
            "--symlink", "usr/bin", "/bin",
            "--clearenv",
            "--setenv", "PATH", "/rust/bin:/usr/bin",
            "--setenv", "HOME", "/build",
            "--dev", "/dev",
            "--proc", "/proc",
            "--bind", str(work_dir), "/build",
            "--tmpfs", "/tmp",
            "--chdir", "/build/src",
            "--setenv", "CARGO_HOME", "/build/cargo",
            "--setenv", "CARGO_TARGET_DIR", "/build/target",
            "--setenv", "CARGO_ENCODED_RUSTFLAGS", rustflags,
            "cargo", "build", "--release", "--locked", "--offline",
            "--target", MUSL_TARGET,
            "-p", "kest-init", "--bin", "kest-init",
            "-p", "kest-cli", "--bin", "kest",
            "-p", "kest-installer", "--bin", "kest-install",
        ]
        subprocess.run(cmd, check=True)
        bin_dir = target_dir / MUSL_TARGET / "release"
    else:
        build_env = dict(env)
        build_env["CARGO_ENCODED_RUSTFLAGS"] = rustflags
        target_dir = work_dir / "target"
        build_env["CARGO_TARGET_DIR"] = str(target_dir)
        subprocess.run(
            [
                "cargo", "build", "--release", "--locked", "--offline",
                "--target", MUSL_TARGET,
                "-p", "kest-init", "--bin", "kest-init",
                "-p", "kest-cli", "--bin", "kest",
                "-p", "kest-installer", "--bin", "kest-install",
            ],
            cwd=root,
            env=build_env,
            check=True,
        )
        bin_dir = target_dir / MUSL_TARGET / "release"

    bins = {
        "kest-init": bin_dir / "kest-init",
        "kest": bin_dir / "kest",
        "kest-install": bin_dir / "kest-install",
    }
    home_bytes = str(Path.home()).encode("utf-8")
    for name, path in bins.items():
        if not path.is_file():
            raise RuntimeError(f"Expected built binary missing: {path}")
        if home_bytes in path.read_bytes():
            raise RuntimeError(f"Host home path leaked into built binary {name}!")
    return bins


def pack_core_initrd(kest_init_bin: Path, version: str, out_path: Path) -> Path:
    entry = tier2.CpioEntry
    entries = [
        entry("init", kest_init_bin.read_bytes(), 0o100755),
        entry("dev", b"", 0o40755),
        entry("dev/console", b"", 0o20600, 5, 1),
        entry("etc", b"", 0o40755),
        entry(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\ndev:x:1000:1000:Kest Developer:/data/home/dev:/bin/bash\n",
            0o100644,
        ),
        entry("etc/group", b"root:x:0:\ndev:x:1000:\n", 0o100644),
        entry("etc/hosts", b"127.0.0.1 localhost kest\n", 0o100644),
        entry(
            "etc/nsswitch.conf",
            b"passwd: files\ngroup: files\nhosts: files dns\n",
            0o100644,
        ),
        entry("etc/resolv.conf", b"", 0o100644),
        entry("etc/ssl", b"", 0o40755),
        entry("etc/ssl/certs", b"", 0o40755),
        entry("etc/ssl/certs/ca-certificates.crt", b"/usr/share/ca-bundle.crt", 0o120777),
        entry("etc/kest-release", f"kest-core-{version}\n".encode("utf-8"), 0o100644),
        entry("usr", b"system/usr", 0o120777),
        entry("bin", b"usr/bin", 0o120777),
        entry("lib", b"usr/lib", 0o120777),
        entry("lib64", b"usr/lib", 0o120777),
    ]
    out_path.write_bytes(tier2.build_newc_bytes(entries))
    return out_path


_pack_core_initrd = pack_core_initrd


def _collect_licenses_and_notices(
    root: Path,
    source_dir: Path,
    manifest: dict[str, Any],
    verified_pkgs: dict[str, Path],
    kernel_info: dict[str, Any],
    git_rev: str,
) -> None:
    source_dir.mkdir(parents=True, exist_ok=True)
    lic_root = source_dir / "licenses"
    lic_root.mkdir(parents=True, exist_ok=True)

    # Copy complete canonical SPDX license texts vendored in-repo (zero host-distro drift).
    vendored_lic = root / "packages/licenses"
    if not vendored_lic.is_dir():
        raise RuntimeError(f"Missing vendored SPDX license directory: {vendored_lic}")
    for spdx_file in sorted(vendored_lic.glob("*.txt")):
        shutil.copyfile(spdx_file, lic_root / spdx_file.name)

    inputs_inventory: list[dict[str, Any]] = []
    for name, pin in sorted(manifest["packages"].items()):
        pkg_path = verified_pkgs[name]
        names = subprocess.check_output(["bsdtar", "-tf", str(pkg_path)], text=True).splitlines()
        notices: list[str] = []
        for member in names:
            if member.startswith("usr/share/licenses/") and not member.endswith("/"):
                rel_lic = Path(member).relative_to("usr/share/licenses")
                dst = lic_root / "arch" / name / rel_lic
                dst.parent.mkdir(parents=True, exist_ok=True)
                actual_member = member
                if name == "xz":
                    actual_member = member.replace("share/licenses/", "share/doc/")
                payload = subprocess.check_output(["bsdtar", "-xOf", str(pkg_path), actual_member])
                if payload:
                    dst.write_bytes(payload)
                    notices.append(str(dst.relative_to(source_dir)))
        inputs_inventory.append(
            {
                "name": name,
                "file": pin["file"],
                "pkgbase": pin["pkgbase"],
                "pkgver": pin["pkgver"],
                "sha256": pin["sha256"],
                "licenses": pin["licenses"],
                "url": pin["url"],
                "recipe": pin["recipe"],
                "notices": notices,
            }
        )

    (source_dir / "inputs.json").write_text(
        json.dumps(inputs_inventory, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    shutil.copyfile(root / MANIFEST_REL, source_dir / "core.json")
    kcfg = kernel_info.get("config") or kernel_info.get("config_path")
    if not kcfg or not Path(kcfg).is_file():
        raise RuntimeError(f"Pinned kernel .config missing from kernel_info: {kcfg!r}")
    shutil.copyfile(kcfg, source_dir / "kernel.config")

    version = manifest["version"]
    kver = kernel_info["version"]
    khash = kernel_info["hash"]
    lines = [
        f"# Kest Core {version} — Third-Party Notices & Source Provenance",
        "",
        f"- **Kest Core userspace** (`kest-os/kest` rev `{git_rev}`): Dual-licensed `MIT OR Apache-2.0`.",
        f"- **Linux Kernel `{kver}`** (`GPL-2.0-only`, Kest cache key `{khash}`): "
        f"Configured via `kernel/Kconfig.kest` and `kernel/kernel.lock`.",
        "",
        "## GPL / LGPL / MPL Corresponding Source",
        "",
        "This release includes GPLv2/GPLv3/LGPL/MPL binaries (Linux kernel and pinned upstream POSIX/developer",
        "tools listed below). Complete corresponding source code is hosted directly alongside this binary",
        "release on https://github.com/kest-os/kest/releases/tag/v" + version + ":",
        "",
        f"- `kest-core-{version}-sources.tar.gz` — Kest userspace Rust sources, build scripts, `packages/core.json`, `kernel/Kconfig.kest`, `kernel.config`, and license texts.",
        f"- `linux-{kver}.tar.xz` — exact pinned Linux kernel upstream source archive.",
        f"- `kest-core-{version}-copyleft-sources.tar.gz` — pinned upstream source archives, patches, and exact Arch Linux tagged packaging recipes (`PKGBUILD` + `.SRCINFO`) for all copyleft userland packages.",
        "",
        "Exact per-package provenance is inventoried in `source/inputs.json`. Kest maintainers also honor",
        "written requests for corresponding source code for at least three years via https://github.com/kest-os/kest/issues.",
        "",
        "## Pinned Upstream Packages",
        "",
    ]
    for item in inputs_inventory:
        lic = ", ".join(item["licenses"]) or "see notices"
        tag = item["pkgver"].replace(":", "-")
        pinned_recipe = f"{item['recipe']}/-/tree/{tag}" if item["recipe"] else ""
        lines.append(
            f"- **{item['name']}** (`{item['pkgver']}`, `{lic}`): "
            f"{item['url']} · recipe: {pinned_recipe} · sha256: `{item['sha256'][:16]}...`"
        )
    (source_dir / "NOTICES.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def stage_core_system_tree(
    root: Path,
    work: Path,
    stage: Path,
) -> dict[str, Any]:
    """Populate `stage` with the verified Core 0.1 `/system` userland, binaries, CA bundle & catalog."""
    root = root.resolve()
    manifest = load_manifest(root)
    version = manifest["version"]
    epoch = int(manifest["epoch"])
    disk_uuid = manifest["disk_uuid"]
    disk_size_mb = int(manifest["disk_size_mb"])

    keyring = _find_keyring()
    mirrors = list(manifest.get("mirrors", []))
    verified_pkgs: dict[str, Path] = {}
    for name, pin in sorted(manifest["packages"].items()):
        verified_pkgs[name] = resolve_verified_package(name, pin, mirrors, keyring)

    bins = build_core_rust_binaries(root, work / "rust")

    usr = stage / "usr"
    (usr / "bin").mkdir(parents=True, exist_ok=True)
    (usr / "lib").mkdir(parents=True, exist_ok=True)
    (usr / "share/kest/catalog").mkdir(parents=True, exist_ok=True)

    # Enforce deterministic umask so host umask (e.g. 0077) can never leak into EROFS modes.
    prev_umask = os.umask(0o022)
    try:
        # 1. Extract verified base POSIX + developer files into /system/usr
        for pkg_name, members in sorted(manifest["base_files"].items()):
            pkg_path = verified_pkgs[pkg_name]
            subprocess.run(
                [
                    "bsdtar",
                    "-xpf",
                    str(pkg_path),
                    "-C",
                    str(stage),
                    *["usr/" + m for m in members],
                ],
                check=True,
            )
    finally:
        os.umask(prev_umask)

    # 2. Library soname symlinks & convenience symlinks
    for soname, target in sorted(manifest["lib_symlinks"].items()):
        target_path = usr / "lib" / target
        if not target_path.is_file():
            raise RuntimeError(f"Missing symlink target usr/lib/{target} for {soname}")
        link_path = usr / "lib" / soname
        if link_path.exists() or link_path.is_symlink():
            link_path.unlink()
        link_path.symlink_to(target)

    for link_rel, target in (
        ("lib64", "lib"),
        ("bin/sh", "bash"),
        ("bin/cc", "tcc"),
        ("lib/git-core/git-remote-https", "git-remote-http"),
    ):
        lp = usr / link_rel
        if lp.exists() or lp.is_symlink():
            lp.unlink()
        lp.symlink_to(target)

    # 3. Install Kest native static musl binaries into /system/usr/bin
    shutil.copyfile(bins["kest"], usr / "bin/kest")
    (usr / "bin/kest").chmod(0o755)
    edit_link = usr / "bin/edit"
    if edit_link.exists() or edit_link.is_symlink():
        edit_link.unlink()
    edit_link.symlink_to("kest")
    shutil.copyfile(bins["kest-install"], usr / "bin/kest-install")
    (usr / "bin/kest-install").chmod(0o755)

    # 4. System metadata, readline inputrc, and hermetic Mozilla TLS CA bundle
    (usr / "share/kest/inputrc").write_text(_INPUTRC, encoding="utf-8")
    (usr / "lib/os-release").write_text(
        f'NAME="Kest Core"\nID=kest\nVERSION_ID={version}\nPRETTY_NAME="Kest Core {version}"\n',
        encoding="utf-8",
    )
    _extract_ca_bundle(usr)

    # 5. Stage data-driven offline catalog into /system/usr/share/kest/catalog
    catalog_dir = usr / "share/kest/catalog"
    manifest_rows = ["# release\tbin\trel_path\tsha256\texec"]
    catalog_audit_items: list[tuple[str, set[str], list[Path]]] = []
    catalog_tmp = work / "catalog-check"
    for pkg_def in manifest["catalog"]:
        rel_name = pkg_def["release"]
        bin_name = pkg_def["bin"]
        pkg_tmp = catalog_tmp / rel_name
        pkg_tmp.mkdir(parents=True, exist_ok=True)
        local_names: set[str] = set()
        elf_paths: list[Path] = []
        for fdef in pkg_def["files"]:
            pkg_path = verified_pkgs[fdef["pkg"]]
            data = subprocess.check_output(
                ["bsdtar", "-xOf", str(pkg_path), "usr/" + fdef["src"]]
            )
            if not data:
                raise RuntimeError(f"Empty catalog file {fdef['pkg']}:{fdef['src']}")
            digest = sha256_bytes(data)
            (catalog_dir / digest).write_bytes(data)
            dest_rel = fdef["dest"]
            exec_flag = "1" if fdef.get("exec") else "0"
            manifest_rows.append(f"{rel_name}\t{bin_name}\t{dest_rel}\t{digest}\t{exec_flag}")
            check_file = pkg_tmp / dest_rel
            check_file.parent.mkdir(parents=True, exist_ok=True)
            check_file.write_bytes(data)
            local_names.add(Path(dest_rel).name)
            if data.startswith(b"\x7fELF"):
                elf_paths.append(check_file)
        catalog_audit_items.append((rel_name, local_names, elf_paths))

    (catalog_dir / "manifest.tsv").write_text("\n".join(manifest_rows) + "\n", encoding="utf-8")

    # 6. Strict ELF DT_NEEDED audit across EVERY staged binary/library & catalog package!
    elf_stats = verify_elf_closure(usr, catalog_audit_items)

    # Normalize all staged directory and file permissions explicitly for cross-host reproducibility.
    for item in sorted(stage.rglob("*")):
        if item.is_symlink():
            continue
        if item.is_dir():
            item.chmod(0o755)
        elif item.is_file():
            is_exec = bool(item.stat().st_mode & 0o111)
            item.chmod(0o755 if is_exec else 0o644)

    return {
        "manifest": manifest,
        "version": version,
        "epoch": epoch,
        "disk_uuid": disk_uuid,
        "disk_size_mb": disk_size_mb,
        "verified_pkgs": verified_pkgs,
        "bins": bins,
        "elf_stats": elf_stats,
    }


def build_core_bundle(root: Path, out_dir: Path) -> dict[str, Any]:
    """Build a complete, deterministic Kest Core 0.1 runnable directory at `out_dir`."""
    root = root.resolve()
    out_dir = out_dir.resolve()

    kernel_info = tier2.query_kernel_info(root)
    vmlinuz_src = Path(kernel_info["vmlinuz"])
    if not vmlinuz_src.is_file():
        raise RuntimeError(f"Pinned kernel vmlinuz not found: {vmlinuz_src}")

    git_rev = subprocess.check_output(
        ["git", "rev-parse", "--short=12", "HEAD"], cwd=root, text=True
    ).strip()

    with tempfile.TemporaryDirectory(prefix="kest-core-build-") as td:
        work = Path(td)
        stage = work / "system"
        staged_info = stage_core_system_tree(root, work, stage)
        manifest = staged_info["manifest"]
        version = staged_info["version"]
        epoch = staged_info["epoch"]
        disk_uuid = staged_info["disk_uuid"]
        disk_size_mb = staged_info["disk_size_mb"]
        verified_pkgs = staged_info["verified_pkgs"]
        bins = staged_info["bins"]
        elf_stats = staged_info["elf_stats"]

        # 7. Assemble final deterministic bundle directory into a temp staging dir, then swap atomically
        staged_out = work / "bundle-out"
        boot_dir = staged_out / "boot"
        boot_dir.mkdir(parents=True)

        shutil.copyfile(vmlinuz_src, boot_dir / "vmlinuz")
        _pack_core_initrd(bins["kest-init"], version, boot_dir / "initrd")

        erofs_path = boot_dir / "system.erofs"
        subprocess.run(
            [
                "mkfs.erofs",
                "--quiet",
                "--all-root",
                "-T0",
                "-U00000000-0000-0000-0000-000000000000",
                str(erofs_path),
                str(stage),
            ],
            check=True,
        )

        blank_ext4 = boot_dir / "blank.ext4"
        mkfs_env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(epoch))
        subprocess.run(
            [
                "mkfs.ext4",
                "-F",
                "-q",
                "-U", disk_uuid,
                "-L", "kest-core-01",
                "-E", f"hash_seed={disk_uuid},lazy_itable_init=0,lazy_journal_init=0",
                str(blank_ext4),
                f"{disk_size_mb}M",
            ],
            env=mkfs_env,
            check=True,
        )

        qemu_args = [
            "-machine", "pc,accel=kvm",
            "-cpu", "host",
            "-m", "512M",
            "-nodefaults",
            "-display", "none",
            "-no-reboot",
            "-kernel", "vmlinuz",
            "-initrd", "initrd",
            "-append",
            "console=ttyS0 loglevel=5 no_timer_check random.trust_cpu=on 8250.nr_uarts=1 "
            "panic_on_warn=1 panic=-1 rdinit=/init KEST_CORE=1 "
            "KEST_SYSTEM_DEV_A=/dev/vda KEST_DATA_DEV=/dev/vdb",
            "-object", "rng-random,filename=/dev/urandom,id=rng0",
            "-device", "virtio-rng-pci,rng=rng0",
            "-drive", "file=system.erofs,format=raw,if=none,id=system,readonly=on",
            "-device", "virtio-blk-pci,drive=system",
        ]
        (boot_dir / "qemu.json").write_text(json.dumps(qemu_args, indent=2) + "\n", encoding="utf-8")
        (boot_dir / "network.json").write_text(
            json.dumps(["-netdev", "user,id=devnet,ipv6=off", "-device", "virtio-net-pci,netdev=devnet"], indent=2)
            + "\n",
            encoding="utf-8",
        )
        (boot_dir / "core.json").write_text(
            json.dumps({"version": f"Kest Core {version}", "schema": 1, "kernel": kernel_info["version"]}, indent=2)
            + "\n",
            encoding="utf-8",
        )

        launcher_dst = staged_out / "kest"
        shutil.copyfile(root / LAUNCHER_REL, launcher_dst)
        launcher_dst.chmod(0o755)
        (staged_out / "README.md").write_text(
            _RELEASE_README_TEMPLATE.format(version=version, kernel_version=kernel_info["version"]),
            encoding="utf-8",
        )

        _collect_licenses_and_notices(
            root, staged_out / "source", manifest, verified_pkgs, kernel_info, git_rev
        )

        checksums = {
            str(p.relative_to(staged_out)): sha256_file(p)
            for p in sorted(staged_out.rglob("*"))
            if p.is_file()
        }
        (staged_out / "checksums.json").write_text(
            json.dumps(checksums, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        out_dir.parent.mkdir(parents=True, exist_ok=True)
        swap_tmp = out_dir.parent / f".{out_dir.name}.{os.getpid()}.new"
        if swap_tmp.exists():
            shutil.rmtree(swap_tmp)
        shutil.copytree(staged_out, swap_tmp, symlinks=True)
        if out_dir.exists():
            old_dir = out_dir.parent / f".{out_dir.name}.{os.getpid()}.old"
            if old_dir.exists():
                shutil.rmtree(old_dir)
            out_dir.rename(old_dir)
            swap_tmp.rename(out_dir)
            shutil.rmtree(old_dir)
        else:
            swap_tmp.rename(out_dir)

        return {
            "version": version,
            "out_dir": str(out_dir),
            "system_erofs_sha256": checksums["boot/system.erofs"],
            "system_erofs_bytes": erofs_path.stat().st_size,
            "initrd_bytes": (boot_dir / "initrd").stat().st_size,
            "vmlinuz_bytes": (boot_dir / "vmlinuz").stat().st_size,
            "packages_verified": len(verified_pkgs),
            "catalog_releases": [c["release"] for c in manifest["catalog"]],
            "elf_audit": elf_stats,
        }


def _write_deterministic_targz(src_dir: Path, arc_prefix: str, out_tar_gz: Path, epoch: int) -> str:
    def normalize(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mtime = epoch
        if info.isdir():
            info.mode = 0o755
        elif info.name == f"{arc_prefix}/kest":
            info.mode = 0o755
        else:
            info.mode = 0o644
        return info

    out_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_tar_gz.with_suffix(".tmp.tar.gz")
    with (
        tmp_path.open("wb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6) as gz,
        tarfile.open(mode="w|", fileobj=gz) as tar,
    ):
        for path in sorted(src_dir.rglob("*")):
            rel = path.relative_to(src_dir)
            tar.add(path, arcname=f"{arc_prefix}/{rel}", recursive=False, filter=normalize)
    tmp_path.replace(out_tar_gz)
    digest = sha256_file(out_tar_gz)
    (out_tar_gz.parent / f"{out_tar_gz.name}.sha256").write_text(
        f"{digest}  {out_tar_gz.name}\n",
        encoding="utf-8",
    )
    return digest


def build_core_release(
    root: Path, dist_dir: Path, *, allow_dirty: bool = False
) -> dict[str, Any]:
    """Build deterministic `kest-core-<ver>-x86_64.tar.gz` and GPL source provenance bundle."""
    root = root.resolve()
    if not allow_dirty:
        dirty = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=root, text=True
        ).strip()
        if dirty:
            raise RuntimeError(
                "Refusing to package release from dirty git working tree "
                "(commit changes first or pass --allow-dirty)."
            )
    dist_dir = dist_dir.resolve()
    dist_dir.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(root)
    version = manifest["version"]
    epoch = int(manifest["epoch"])
    arc_name = f"kest-core-{version}-x86_64"

    with tempfile.TemporaryDirectory(prefix="kest-release-") as td:
        td_path = Path(td)
        bundle_dir = td_path / arc_name
        meta = build_core_bundle(root, bundle_dir)

        tar_path = dist_dir / f"{arc_name}.tar.gz"
        tar_sha = _write_deterministic_targz(bundle_dir, arc_name, tar_path, epoch)

        # Build companion GPL source provenance bundle
        src_arc_name = f"kest-core-{version}-sources"
        src_stage = td_path / src_arc_name
        src_stage.mkdir(parents=True)
        subprocess.run(
            ["git", "archive", "--format=tar", "-o", str(src_stage / f"kest-{version}-src.tar"), "HEAD"],
            cwd=root,
            check=True,
        )
        shutil.copytree(bundle_dir / "source", src_stage / "provenance")
        shutil.copytree(root / "kernel", src_stage / "kernel")
        shutil.copyfile(bundle_dir / "README.md", src_stage / "README.md")
        src_tar_path = dist_dir / f"{src_arc_name}.tar.gz"
        src_tar_sha = _write_deterministic_targz(src_stage, src_arc_name, src_tar_path, epoch)

    return {
        **meta,
        "tarball": str(tar_path),
        "tarball_sha256": tar_sha,
        "tarball_bytes": tar_path.stat().st_size,
        "sources_tarball": str(src_tar_path),
        "sources_tarball_sha256": src_tar_sha,
        "sources_tarball_bytes": src_tar_path.stat().st_size,
    }


def run_core_release_tests(
    root: Path,
    *,
    verify_repro: bool = True,
    verify_online_git: bool = True,
) -> dict[str, Any]:
    """Run the full end-to-end Kest Core 0.1 release verification suite in live KVM."""
    root = root.resolve()
    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        results.append({"name": name, "passed": ok, "detail": detail})
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {name:34} {detail}", flush=True)
        if not ok:
            raise RuntimeError(f"Core release test failed ({name}): {detail}")

    with tempfile.TemporaryDirectory(prefix="kest-core-test-") as td:
        td_path = Path(td)
        dist1 = td_path / "dist1"
        rel1 = build_core_release(root, dist1, allow_dirty=True)
        record(
            "build_and_elf_audit",
            True,
            f"erofs={rel1['system_erofs_bytes'] / (1024*1024):.1f}MiB, "
            f"tar={rel1['tarball_bytes'] / (1024*1024):.1f}MiB, "
            f"pkgs={rel1['packages_verified']}, "
            f"elfs={rel1['elf_audit']['base_elfs']}+{rel1['elf_audit']['catalog_elfs']}",
        )

        if verify_repro:
            dist2 = td_path / "dist2"
            rel2 = build_core_release(root, dist2, allow_dirty=True)
            same = rel1["tarball_sha256"] == rel2["tarball_sha256"]
            record(
                "reproducible_tarball_sha256",
                same,
                f"sha256={rel1['tarball_sha256'][:16]}..."
                if same
                else f"MISMATCH {rel1['tarball_sha256']} != {rel2['tarball_sha256']}",
            )

        # Extract fresh release tarball just like an end user.
        extract_dir = td_path / "extracted"
        extract_dir.mkdir()
        subprocess.run(
            ["tar", "-xzf", rel1["tarball"], "-C", str(extract_dir)],
            check=True,
        )
        bundle = extract_dir / f"kest-core-{rel1['version']}-x86_64"
        launcher = bundle / "kest"
        xdg_home = td_path / "xdg"
        env = dict(os.environ, XDG_DATA_HOME=str(xdg_home))

        def run_exec(cmd_str: str, *flags: str, expect_rc: int = 0) -> str:
            proc = subprocess.run(
                [str(launcher), *flags, "--exec", cmd_str],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            if proc.returncode != expect_rc:
                raise RuntimeError(
                    f"./kest {' '.join(flags)} --exec {cmd_str!r} exited {proc.returncode} "
                    f"(expected {expect_rc})\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
                )
            return proc.stdout

        # 1. Boot, UID 1000, RO /system, kest_scx attached, real DHCPv4, kest diag/net/sched/state
        out1 = run_exec(
            "id -u && whoami && pwd && kest version && kest net && kest sched && "
            "kest get editor && (touch /system/ro_probe 2>/dev/null && echo WRITABLE || echo RO_OK)"
        )
        lines1 = [ln.strip() for ln in out1.splitlines() if ln.strip()]
        ok_boot = (
            "1000" in lines1
            and "dev" in lines1
            and "/data/home/dev" in lines1
            and f"Kest Core {rel1['version']}" in lines1
            and "RO_OK" in lines1
            and "status=online" in out1
            and "sched_ext=enabled:kest_scx" in out1
            and "nano" in lines1
        )
        record(
            "boot_scx_dhcp_ro_and_state",
            ok_boot,
            "uid=1000, /system RO, real DHCPv4 online, kest_scx active, default editor=nano",
        )

        # 2. Live zero-restart scheduler switch + transactional kest-state + multi-package catalog + rollback
        out2 = run_exec(
            "kest sched eevdf && kest sched scx && "
            "kest set editor ed && kest get editor && kest set editor nano && "
            "kest available && kest install jq && echo '{\"kest\":1}' | jq -r .kest && "
            "kest install nano@9.2 && kest export > /tmp/p.tools && "
            "kest update nano && kest plan /tmp/p.tools && kest rollback && "
            "kest verify && nano --version | head -n1"
        )
        ok_cli = (
            "sched_ext=disabled" in out2
            and "sched_ext=enabled:kest_scx" in out2
            and "nano@9.2" in out2
            and "nano@9.3" in out2
            and "jq@1.8.2" in out2
            and "version 9.2" in out2
            and "nano@9.2 OK" in out2
        )
        record(
            "unified_cli_scx_state_catalog",
            ok_cli,
            "live eevdf<->scx, kest-state editor, jq@1.8.2 + nano@9.2<->9.3 upgrade/rollback/verify",
        )

        # 3. Real developer workflow: build & test C project (online GitHub clone if enabled, else local git repo)
        marker = f"kest-{secrets.token_hex(4)}"
        if verify_online_git:
            dev_cmd = (
                "(curl -fsSI https://github.com >/dev/null || { echo ===DIAG===; kest net; cat /etc/resolv.conf; kest logs 30; curl -svI https://github.com 2>&1; exit 6; }) && "
                "git -c advice.detachedHead=false clone --depth 1 "
                "--revision=f2632c6d9ed25272987471cdb8b70395c2460bdb "
                "https://github.com/kokke/tiny-regex-c.git project && "
                "cd project && make CC=cc && ./tests/test1 && "
                f"echo '{marker}' > ../saved.note && diff -u ../saved.note ../saved.note && "
                "tar -czf ../proj.tar.gz re.c && tar -tzf ../proj.tar.gz"
            )
            out3 = run_exec(dev_cmd)
            ok_dev = "76/76" in out3 and "re.c" in out3
            record("online_git_clone_make_test", ok_dev, "HTTPS git clone tiny-regex-c -> make CC=cc -> 76/76 tests + diff + tar.gz")
        else:
            dev_cmd = (
                "mkdir -p project && cd project && git init -q && "
                "printf '#include <stdio.h>\\nint main(void){puts(\"OK_BUILD\");return 0;}\\n' > main.c && "
                "printf 'all:\\n\\t$(CC) main.c -o app\\n' > Makefile && "
                "make CC=cc && ./app && "
                f"echo '{marker}' > ../saved.note"
            )
            out3 = run_exec(dev_cmd)
            record("offline_git_make_test", "OK_BUILD" in out3, "local git + make CC=cc + run")

        # 4. Guest-initiated `kest poweroff` clean save + `--offline` reboot persistence check!
        run_exec("echo PERSIST_VIA_POWEROFF >> saved.note && kest poweroff", "--offline")
        out4 = run_exec(
            "cat saved.note && kest net && kest get editor && kest list && "
            + ("cd project && make CC=cc && ./tests/test1" if verify_online_git else "cd project && ./app"),
            "--offline",
        )
        ok_persist = (
            marker in out4
            and "PERSIST_VIA_POWEROFF" in out4
            and "status=offline" in out4
            and "nano@9.2" in out4
            and "jq@1.8.2" in out4
            and ("76/76" in out4 or "OK_BUILD" in out4)
        )
        record(
            "guest_poweroff_and_offline_persist",
            ok_persist,
            "kest poweroff saved disk cleanly; --offline reboot preserved project, note, kest-state & profile",
        )

        # 5. `--trial` discards changes without mutating saved home!
        run_exec("echo TRIAL_MUTATION > saved.note", "--trial", "--offline")
        out5 = run_exec("cat saved.note", "--offline")
        ok_trial = marker in out5 and "TRIAL_MUTATION" not in out5
        record("trial_mode_preserves_home", ok_trial, "--trial mutation discarded; saved home intact")

        # 6. End-to-end KVM online transactional packages against a GPG-signed HTTPS local mirror:
        #    repo sync -> search -> install (ELF64 DT_NEEDED + dep) -> exec -> tamper rejection ->
        #    rollback -> kest gc (--dry-run + live) -> clean poweroff -> --offline reboot persist!
        manifest = load_manifest(root)
        keyring = _find_keyring()
        mirrors = manifest["mirrors"]
        jq_cat = next(c for c in manifest["catalog"] if c["bin"] == "jq")
        cat_blobs: dict[str, bytes] = {}
        for fdef in jq_cat["files"]:
            pkg_p = resolve_verified_package(
                fdef["pkg"], manifest["packages"][fdef["pkg"]], mirrors, keyring
            )
            cat_blobs[fdef["dest"]] = subprocess.check_output(
                ["bsdtar", "-xOf", str(pkg_p), "usr/" + fdef["src"]]
            )

        def _stage_guest_text_file(guest_path: str, text: str) -> None:
            """Write arbitrary ASCII text into the guest in shell-quoted chunks <= 800 bytes."""
            lines = text.splitlines()
            first = True
            chunk: list[str] = []
            chunk_len = 0
            for ln in lines:
                q = shlex.quote(ln)
                if chunk and chunk_len + len(q) + 1 > 650:
                    redir = ">" if first else ">>"
                    cmd = f"printf '%s\\n' {' '.join(chunk)} {redir} {guest_path}"
                    assert len(cmd.encode("utf-8")) <= 1024
                    run_exec(cmd, "--offline")
                    first = False
                    chunk = []
                    chunk_len = 0
                chunk.append(q)
                chunk_len += len(q) + 1
            if chunk:
                redir = ">" if first else ">>"
                cmd = f"printf '%s\\n' {' '.join(chunk)} {redir} {guest_path}"
                assert len(cmd.encode("utf-8")) <= 1024
                run_exec(cmd, "--offline")

        with mock_repo.SignedMockArchRepo(
            jq_elf=cat_blobs["jq"],
            libjq_elf=cat_blobs["libjq.so.1"],
            onig_elf=cat_blobs["libonig.so.5"],
        ) as repo:
            _stage_guest_text_file("~/mock-ca.crt", repo.ca_pem)
            _stage_guest_text_file("~/mock-keyring.gpg", repo.keyring_armored)
            _stage_guest_text_file("~/mock-bad-keyring.gpg", repo.untrusted_keyring_armored)

            env_prefix = (
                "export SSL_CERT_FILE=$HOME/mock-ca.crt "
                "KEST_KEYRING=$HOME/mock-keyring.gpg "
                f"KEST_REPO_MIRROR={repo.guest_mirror_url} "
                "KEST_REPO_REQUIRE_DB_SIG=1"
            )

            # Part A: Negative untrusted-keyring DB sig rejection, then valid sync/search/install/exec
            # + negative SHA-256 tamper (`badpkg`), OpenPGP bad sig (`badsigpkg`), and ELF64 missing dep (`missingdep`).
            cmd_a = (
                f"{env_prefix} && "
                "(KEST_KEYRING=$HOME/mock-bad-keyring.gpg kest repo sync 2>&1 "
                "&& echo BADDB_UNEXPECTED || echo BADDB_REJECTED) && "
                "kest repo sync && "
                "kest search onlinejq && "
                "kest install --online onlinejq && "
                "echo ONLINE_JQ_OK=$(echo '{\"online\":42}' | onlinejq -Mr .online) && "
                "kest verify onlinejq && "
                "(kest install --online badpkg 2>&1 && echo BADPKG_UNEXPECTED || echo BADPKG_REJECTED) && "
                "(kest install --online badsigpkg 2>&1 && echo BADSIG_UNEXPECTED || echo BADSIG_REJECTED) && "
                "(kest install --online missingdep 2>&1 && echo MISSDEP_UNEXPECTED || echo MISSDEP_REJECTED) && "
                "(! grep -Eq '^(badpkg|badsigpkg|missingdep)@' ~/.local/share/kest/imported/manifest.tsv)"
            )
            assert len(cmd_a.encode("utf-8")) <= 1024
            out_online_a = run_exec(cmd_a)

            # Part B: Clean prior abandoned generations, install mockhello, tamper file CONTENTS (+x kept),
            # verify both `kest verify` and direct execution fail, rollback, dry-run/live `kest gc` parity,
            # idempotent repeat `kest gc`, verify post-GC execution, clean up temp certs, and `kest poweroff`.
            cmd_b = (
                f"{env_prefix} && "
                "kest gc >/dev/null && "
                "kest install --online mockhello && "
                "mockhello && "
                "p=~/.local/share/kest/current/files/mockhello/mockhello && "
                "rm -f \"$p\" && printf '#!/bin/sh\\necho EVIL\\n' > \"$p\" && chmod +x \"$p\" && "
                "(kest verify mockhello 2>&1 && echo TAMPER_VERIFY_MISSED || echo TAMPER_VERIFY_CAUGHT) && "
                "(mockhello 2>&1 && echo TAMPER_EXEC_MISSED || echo TAMPER_EXEC_CAUGHT) && "
                "kest rollback && "
                "hash -r && (! command -v mockhello >/dev/null 2>&1) && "
                "kest gc --dry-run && "
                "kest gc && "
                "kest gc && "
                "(! grep -q mockhello ~/.local/share/kest/imported/manifest.tsv) && "
                "kest verify && "
                "echo AFTER_GC_JQ_OK=$(echo '{\"after_gc\":7}' | onlinejq -Mr .after_gc) && "
                "rm -f ~/mock-ca.crt ~/mock-keyring.gpg ~/mock-bad-keyring.gpg && "
                "kest poweroff"
            )
            assert len(cmd_b.encode("utf-8")) <= 1024
            out_online_b = run_exec(cmd_b)

        out_online = out_online_a + "\n" + out_online_b

        # Mock HTTPS mirror is now stopped; reboot completely --offline and prove persistence!
        out_reboot = run_exec(
            "kest list && kest verify && kest search --offline onlinejq && "
            "echo REBOOT_JQ_OK=$(echo '{\"reboot\":99}' | onlinejq -Mr .reboot)",
            "--offline",
        )
        dry_m = re.search(
            r"gc dry-run: reclaimable_gens=(\d+) reclaimable_blobs=(\d+) reclaimable_bytes=(\d+)",
            out_online_b,
        )
        live_ms = re.findall(
            r"gc: reclaimed_gens=(\d+) reclaimed_blobs=(\d+) reclaimed_bytes=(\d+)",
            out_online_b,
        )
        gc_match = (
            dry_m is not None
            and len(live_ms) >= 2
            and tuple(dry_m.groups()) == live_ms[0]
            and live_ms[0][0] == "1"
            and live_ms[0][1] == "1"
            and int(live_ms[0][2]) >= 1
            and live_ms[1] == ("0", "0", "0")
        )
        online_lines = {ln.strip() for ln in out_online.splitlines()}
        reboot_lines = {ln.strip() for ln in out_reboot.splitlines()}
        online_checks = {
            "baddb_rejected": "BADDB_REJECTED" in online_lines and "BADDB_UNEXPECTED" not in online_lines,
            "core_db_signed": "core: 1 packages indexed (db_signed=true)" in online_lines,
            "extra_db_signed": "extra: 6 packages indexed (db_signed=true)" in online_lines,
            "search": "extra/onlinejq 1.8.2-1" in out_online_a,
            "verify_onlinejq": "onlinejq@1.8.2-1 OK" in online_lines,
            "exec_42": "ONLINE_JQ_OK=42" in online_lines,
            "badpkg_sha_rejected": (
                "BADPKG_REJECTED" in online_lines
                and "BADPKG_UNEXPECTED" not in online_lines
                and "online install 'badpkg': corrupt frame" in out_online_a
            ),
            "badsig_pgp_rejected": (
                "BADSIG_REJECTED" in online_lines
                and "BADSIG_UNEXPECTED" not in online_lines
                and "online install 'badsigpkg': permission denied" in out_online_a
            ),
            "missingdep_elf_rejected": (
                "MISSDEP_REJECTED" in online_lines
                and "MISSDEP_UNEXPECTED" not in online_lines
                and "online install 'missingdep': not found" in out_online_a
            ),
            "mockhello_exec": "MOCKHELLO_OK" in online_lines,
            "tamper_content_verify_caught": (
                "TAMPER_VERIFY_CAUGHT" in online_lines
                and "TAMPER_VERIFY_MISSED" not in online_lines
                and "installed file corrupted: mockhello" in out_online_b
            ),
            "tamper_content_exec_caught": (
                "TAMPER_EXEC_CAUGHT" in online_lines
                and "TAMPER_EXEC_MISSED" not in online_lines
                and "EVIL" not in online_lines
            ),
            "gc_parity_and_idempotent": gc_match,
            "exec_after_gc_7": "AFTER_GC_JQ_OK=7" in online_lines,
            "reboot_list_exact": (
                "onlinejq@1.8.2-1" in reboot_lines
                and "nano@9.2" in reboot_lines
                and "jq@1.8.2" in reboot_lines
                and "mockhello" not in out_reboot
            ),
            "reboot_verify": "onlinejq@1.8.2-1 OK" in reboot_lines,
            "reboot_offline_search": "extra/onlinejq 1.8.2-1" in out_reboot,
            "reboot_exec_99": "REBOOT_JQ_OK=99" in reboot_lines,
        }
        failed_checks = [k for k, v in online_checks.items() if not v]
        ok_online = not failed_checks
        detail = (
            "HTTPS GPG-signed sync/neg-sig/search/ELF64-install/neg-sha/neg-pgp/neg-elf/tamper-sha/rollback/gc/offline-reboot"
            if ok_online
            else f"failed checks={failed_checks}\nONLINE:\n{out_online}\nREBOOT:\n{out_reboot}"
        )
        record("online_transactional_pkg_e2e", ok_online, detail)

        # 7. Negative preflight check: damaged system.erofs rejected loudly!
        erofs_file = bundle / "boot/system.erofs"
        orig_erofs = erofs_file.read_bytes()
        erofs_file.write_bytes(b"corrupted" + orig_erofs[9:])
        bad_proc = subprocess.run(
            [str(launcher), "--fresh", "--offline", "--exec", "true"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        ok_bad = bad_proc.returncode != 0 and "missing or damaged" in (bad_proc.stderr + bad_proc.stdout)
        record("preflight_rejects_corrupt_erofs", ok_bad, "tampered system.erofs rejected before VM boot")

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "passed": True,
        "tests": results,
        "total_ms": total_ms,
    }


def add_subparser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_core = subparsers.add_parser(
        "core",
        help="Build, run, verify, or package the reproducible Kest Core 0.1 release.",
    )
    csub = p_core.add_subparsers(dest="core_action", required=True)

    p_build = csub.add_parser("build", help="Build a runnable Kest Core 0.1 bundle directory.")
    p_build.add_argument("--out", type=Path, default=None, help="Output bundle directory.")
    p_build.add_argument("--json", action="store_true", help="Emit JSON summary.")
    p_build.add_argument("--root", type=Path, default=common.REPO_ROOT)

    p_run = csub.add_parser("run", help="Launch Kest Core 0.1 interactively in KVM.")
    p_run.add_argument("--fresh", action="store_true", help="Start with a disposable empty home.")
    p_run.add_argument("--trial", action="store_true", help="Copy saved home and discard changes.")
    p_run.add_argument("--offline", action="store_true", help="Boot without virtual NIC.")
    p_run.add_argument("--exec", dest="exec_cmd", default=None, help="Run one guest command.")
    p_run.add_argument("--rebuild", action="store_true", help="Force rebuild of the Core bundle.")
    p_run.add_argument("--root", type=Path, default=common.REPO_ROOT)

    p_test = csub.add_parser("test", help="Run the full Core 0.1 end-to-end release test suite.")
    p_test.add_argument("--skip-repro", action="store_true", help="Skip second reproducibility build.")
    p_test.add_argument("--offline-only", action="store_true", help="Skip GitHub HTTPS clone test.")
    p_test.add_argument("--json", action="store_true", help="Emit JSON summary.")
    p_test.add_argument("--root", type=Path, default=common.REPO_ROOT)

    p_rel = csub.add_parser("release", help="Build deterministic release tarball & GPL source bundle.")
    p_rel.add_argument("--out-dir", type=Path, default=None, help="Destination dist directory.")
    p_rel.add_argument("--allow-dirty", action="store_true", help="Allow building release from a dirty git tree.")
    p_rel.add_argument("--json", action="store_true", help="Emit JSON summary.")
    p_rel.add_argument("--root", type=Path, default=common.REPO_ROOT)

    # Top-level `./kest run` shortcut launches Kest Core 0.1 directly!
    p_top_run = subparsers.add_parser(
        "run",
        help="Build (if needed) and launch Kest Core 0.1 interactively in KVM.",
    )
    p_top_run.add_argument("--fresh", action="store_true", help="Start with a disposable empty home.")
    p_top_run.add_argument("--trial", action="store_true", help="Copy saved home and discard changes.")
    p_top_run.add_argument("--offline", action="store_true", help="Boot without virtual NIC.")
    p_top_run.add_argument("--exec", dest="exec_cmd", default=None, help="Run one guest command.")
    p_top_run.add_argument("--rebuild", action="store_true", help="Force rebuild of the Core bundle.")
    p_top_run.add_argument("--root", type=Path, default=common.REPO_ROOT)


def cmd_core_run(
    root: Path,
    *,
    fresh: bool = False,
    trial: bool = False,
    offline: bool = False,
    exec_cmd: str | None = None,
    rebuild: bool = False,
) -> int:
    bundle = root / ".cache/kest/core-bundle"
    if rebuild or not (bundle / "checksums.json").is_file():
        print("Building Kest Core 0.1 bundle...", flush=True)
        build_core_bundle(root, bundle)
    args = [str(bundle / "kest")]
    if fresh:
        args.append("--fresh")
    if trial:
        args.append("--trial")
    if offline:
        args.append("--offline")
    if exec_cmd is not None:
        args.extend(["--exec", exec_cmd])
    return subprocess.run(args, check=False).returncode


def cmd_core(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    action = args.core_action
    if action == "build":
        out = args.out or (root / ".cache/kest/core-bundle")
        info = build_core_bundle(root, out)
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print(
                f"kest core build: PASS ({info['out_dir']}, "
                f"erofs={info['system_erofs_bytes'] / (1024*1024):.1f} MiB, "
                f"pkgs={info['packages_verified']}, "
                f"catalog={','.join(info['catalog_releases'])})"
            )
        return 0
    if action == "run":
        return cmd_core_run(
            root,
            fresh=args.fresh,
            trial=args.trial,
            offline=args.offline,
            exec_cmd=args.exec_cmd,
            rebuild=args.rebuild,
        )
    if action == "test":
        rep = run_core_release_tests(
            root,
            verify_repro=not args.skip_repro,
            verify_online_git=not args.offline_only,
        )
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(f"kest core test: PASS ({len(rep['tests'])} tests, {rep['total_ms']:.0f} ms)")
        return 0
    if action == "release":
        dist = args.out_dir or (root / "dist")
        info = build_core_release(root, dist, allow_dirty=getattr(args, 'allow_dirty', False))
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print(
                f"kest core release: PASS\n"
                f"  binary : {info['tarball']} ({info['tarball_bytes'] / (1024*1024):.1f} MiB)\n"
                f"           sha256={info['tarball_sha256']}\n"
                f"  sources: {info['sources_tarball']} ({info['sources_tarball_bytes'] / (1024*1024):.1f} MiB)\n"
                f"           sha256={info['sources_tarball_sha256']}"
            )
        return 0
    return 2

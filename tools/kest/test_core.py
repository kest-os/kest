"""Fast host-only unit tests for `packages/core.json` and `./kest core`."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cli  # noqa: E402
import core  # noqa: E402
import mock_repo  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestCoreManifestAndCli(unittest.TestCase):
    def test_packages_core_json_schema_and_integrity(self) -> None:
        m = core.load_manifest(REPO_ROOT)
        self.assertEqual(m["schema"], 1)
        self.assertEqual(m["version"], "0.1.0")
        pkgs = m["packages"]
        self.assertGreaterEqual(len(pkgs), 40)

        for name, pin in pkgs.items():
            self.assertEqual(len(pin["sha256"]), 64, f"bad sha256 for {name}")
            self.assertTrue(pin["signature"], f"missing GPG signature for {name}")
            self.assertTrue(pin["pkgbase"], f"missing pkgbase for {name}")
            self.assertTrue(pin["recipe"].startswith("https://"), f"bad recipe for {name}")

        # Every base_files entry must reference a pinned package
        for name, files in m["base_files"].items():
            self.assertIn(name, pkgs, f"unpinned base_files pkg: {name}")
            self.assertTrue(files, f"empty file list for {name}")

        # Every catalog package must reference pinned packages and include an executable
        releases = set()
        for entry in m["catalog"]:
            releases.add(entry["release"])
            self.assertTrue(any(f.get("exec") for f in entry["files"]))
            for f in entry["files"]:
                self.assertIn(f["pkg"], pkgs, f"unpinned catalog pkg: {f['pkg']}")
        self.assertIn("nano@9.2", releases)
        self.assertIn("nano@9.3", releases)
        self.assertIn("jq@1.8.2", releases)

    def test_cli_wires_core_and_run_subcommands(self) -> None:
        parser = cli.build_parser()
        a_build = parser.parse_args(["core", "build", "--json"])
        self.assertEqual((a_build.command, a_build.core_action, a_build.json), ("core", "build", True))
        a_rel = parser.parse_args(["core", "release", "--json"])
        self.assertEqual((a_rel.command, a_rel.core_action, a_rel.json), ("core", "release", True))
        a_test = parser.parse_args(["core", "test", "--skip-repro", "--offline-only"])
        self.assertEqual((a_test.command, a_test.core_action, a_test.skip_repro), ("core", "test", True))
        a_run = parser.parse_args(["run", "--fresh", "--offline", "--exec", "kest version"])
        self.assertEqual((a_run.command, a_run.fresh, a_run.offline, a_run.exec_cmd), ("run", True, True, "kest version"))

    def test_signed_mock_arch_repo_serves_https_signed_db_and_tampered_negative(self) -> None:
        import base64
        import gzip
        import hashlib
        import io
        import os
        import socket
        import ssl
        import subprocess
        import tarfile
        import tempfile
        import urllib.request
        from unittest import mock

        # 1. Deterministic archive builders produce byte-identical outputs across repeated calls
        spec = mock_repo.MockPackageSpec(
            repo="extra",
            name="detpkg",
            version="1.0.0-1",
            desc="Deterministic test",
            files=(("usr/bin/detpkg", b"#!/bin/sh\necho det\n", 0o755),),
        )
        self.assertEqual(
            mock_repo.build_arch_pkg_tar_gz(spec),
            mock_repo.build_arch_pkg_tar_gz(spec),
        )

        # 2. Missing host tool fails hard (zero silent skips)
        with mock.patch.dict(os.environ, {"PATH": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                mock_repo._require_tool("gpg")

        # 3. Live HTTPS repo serves real GPG-verifiable core/extra DBs, packages, and negative fixtures
        tmp_seen: Path | None = None
        port_seen = 0
        with mock_repo.SignedMockArchRepo(
            jq_elf=b"#!/bin/sh\necho jq\n",
            libjq_elf=b"stub-libjq",
            onig_elf=b"stub-onig-lib",
        ) as repo:
            tmp_seen = repo._tmp
            port_seen = repo.port
            self.assertIn("BEGIN CERTIFICATE", repo.ca_pem)
            self.assertIn("BEGIN PGP PUBLIC KEY BLOCK", repo.keyring_armored)
            self.assertIn("BEGIN PGP PUBLIC KEY BLOCK", repo.untrusted_keyring_armored)
            self.assertNotEqual(repo.keyring_armored, repo.untrusted_keyring_armored)

            ctx = ssl.create_default_context(cadata=repo.ca_pem)

            def fetch(rel: str) -> bytes:
                with urllib.request.urlopen(f"{repo.host_mirror_url}/{rel}", context=ctx, timeout=10) as r:
                    self.assertEqual(r.status, 200)
                    return r.read()

            core_db = fetch("core/os/x86_64/core.db")
            core_sig = fetch("core/os/x86_64/core.db.sig")
            extra_db = fetch("extra/os/x86_64/extra.db")
            extra_sig = fetch("extra/os/x86_64/extra.db.sig")

            descs: dict[str, str] = {}
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(extra_db)), mode="r:") as tf:
                for m in tf.getmembers():
                    if m.name.endswith("/desc"):
                        descs[m.name] = tf.extractfile(m).read().decode("utf-8")
            for expected in (
                "onlinejq-1.8.2-1/desc",
                "mocklib-1.0.0-1/desc",
                "mockhello-1.0.0-1/desc",
                "badpkg-1.0.0-1/desc",
                "badsigpkg-1.0.0-1/desc",
                "missingdep-1.0.0-1/desc",
            ):
                self.assertIn(expected, descs)

            def desc_field(desc_text: str, key: str) -> str:
                lines = desc_text.splitlines()
                idx = lines.index(f"%{key}%")
                return lines[idx + 1].strip()

            onlinejq_pkg = fetch("extra/os/x86_64/onlinejq-1.8.2-1-x86_64.pkg.tar.gz")
            bad_pkg = fetch("extra/os/x86_64/badpkg-1.0.0-1-x86_64.pkg.tar.gz")
            badsig_pkg = fetch("extra/os/x86_64/badsigpkg-1.0.0-1-x86_64.pkg.tar.gz")

            # SHA-256 matches for onlinejq & badsigpkg, mismatches for badpkg
            self.assertEqual(
                hashlib.sha256(onlinejq_pkg).hexdigest(),
                desc_field(descs["onlinejq-1.8.2-1/desc"], "SHA256SUM"),
            )
            self.assertNotEqual(
                hashlib.sha256(bad_pkg).hexdigest(),
                desc_field(descs["badpkg-1.0.0-1/desc"], "SHA256SUM"),
            )
            self.assertEqual(
                hashlib.sha256(badsig_pkg).hexdigest(),
                desc_field(descs["badsigpkg-1.0.0-1/desc"], "SHA256SUM"),
            )

            # Cryptographic GPG verification against exported trusted keyring
            with tempfile.TemporaryDirectory(prefix="kest-gpgv-") as vtd:
                vdir = Path(vtd)
                keyring_bin = vdir / "trusted.gpg"
                subprocess.run(
                    ["gpg", "--options", "/dev/null", "--batch", "--dearmor", "-o", str(keyring_bin)],
                    input=repo.keyring_armored.encode("ascii"),
                    check=True,
                )

                def gpgv_ok(data: bytes, sig: bytes) -> bool:
                    df = vdir / "payload.bin"
                    sf = vdir / "payload.sig"
                    df.write_bytes(data)
                    sf.write_bytes(sig)
                    res = subprocess.run(
                        ["gpgv", "--keyring", str(keyring_bin), str(sf), str(df)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                    return res.returncode == 0

                self.assertTrue(gpgv_ok(core_db, core_sig))
                self.assertTrue(gpgv_ok(extra_db, extra_sig))
                self.assertTrue(
                    gpgv_ok(onlinejq_pkg, base64.b64decode(desc_field(descs["onlinejq-1.8.2-1/desc"], "PGPSIG")))
                )
                self.assertFalse(
                    gpgv_ok(bad_pkg, base64.b64decode(desc_field(descs["badpkg-1.0.0-1/desc"], "PGPSIG")))
                )
                self.assertFalse(
                    gpgv_ok(badsig_pkg, base64.b64decode(desc_field(descs["badsigpkg-1.0.0-1/desc"], "PGPSIG")))
                )

        # 4. Teardown cleaned up temp dir and closed listening port
        assert tmp_seen is not None
        self.assertFalse(tmp_seen.exists())
        with self.assertRaises(ConnectionRefusedError):
            with socket.create_connection(("127.0.0.1", port_seen), timeout=2):
                pass

        # 5. Teardown also cleans up on exception inside context manager
        exc_tmp: Path | None = None
        with self.assertRaises(ValueError):
            with mock_repo.SignedMockArchRepo(
                jq_elf=b"#!/bin/sh\necho jq\n",
                libjq_elf=b"stub-libjq",
                onig_elf=b"stub-onig-lib",
            ) as repo2:
                exc_tmp = repo2._tmp
                raise ValueError("forced-error")
        assert exc_tmp is not None
        self.assertFalse(exc_tmp.exists())


if __name__ == "__main__":
    unittest.main()

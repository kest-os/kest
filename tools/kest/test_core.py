"""Fast host-only unit tests for `packages/core.json` and `./kest core`."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cli  # noqa: E402
import core  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()

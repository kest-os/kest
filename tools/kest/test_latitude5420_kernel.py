"""Audit Dell Latitude 5420 hardware manifest against kernel/Kconfig.kest."""

from __future__ import annotations

from pathlib import Path
import re
import tomllib
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "kernel" / "latitude5420.toml"
KCONFIG_PATH = REPO_ROOT / "kernel" / "Kconfig.kest"

_KCONFIG_ASSIGN_RE = re.compile(r"^CONFIG_([A-Z0-9_]+)=([ymn])$")


def parse_kconfig(path: Path) -> dict[str, str]:
    symbols: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        m = _KCONFIG_ASSIGN_RE.match(line)
        if m:
            symbols[m.group(1)] = m.group(2)
    return symbols


class Latitude5420KernelAuditTests(unittest.TestCase):
    def test_manifest_and_kconfig_cover_all_latitude5420_hardware(self) -> None:
        self.assertTrue(MANIFEST_PATH.is_file(), f"missing {MANIFEST_PATH}")
        self.assertTrue(KCONFIG_PATH.is_file(), f"missing {KCONFIG_PATH}")

        manifest = tomllib.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        kconfig = parse_kconfig(KCONFIG_PATH)

        self.assertEqual(manifest["hardware"]["name"], "Dell Latitude 5420")
        self.assertEqual(manifest["hardware"]["arch"], "x86_64")

        for sym in manifest["kconfig"]["required_builtin"]:
            self.assertEqual(
                kconfig.get(sym),
                "y",
                f"Dell Latitude 5420 requires CONFIG_{sym}=y in kernel/Kconfig.kest",
            )

        for sym in manifest["kconfig"]["required_enabled"]:
            self.assertIn(
                kconfig.get(sym),
                {"y", "m"},
                f"Dell Latitude 5420 requires CONFIG_{sym}=y|m in kernel/Kconfig.kest",
            )

        self.assertGreaterEqual(len(manifest["firmware"]["required_globs"]), 5)


if __name__ == "__main__":
    unittest.main()

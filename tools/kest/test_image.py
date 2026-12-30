"""Host-only unit tests for `./kest image` UEFI GPT USB builder."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cli  # noqa: E402
import image  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


class UefiImageBuilderTests(unittest.TestCase):
    def test_plan_uefi_usb_image_alignment_and_non_overlap(self) -> None:
        plan = image.plan_uefi_usb_image(profile="latitude5420", esp_mb=16, slot_mb=8, data_mb=8)
        self.assertEqual(len(plan.partitions), 4)
        self.assertEqual([p.name for p in plan.partitions], ["KEST_ESP", "KEST_SYS_A", "KEST_SYS_B", "KEST_DATA"])
        for p in plan.partitions:
            self.assertEqual(p.start_lba % image.ALIGN_SECTORS, 0)
            self.assertGreaterEqual(p.start_lba, plan.first_usable_lba)
            self.assertLessEqual(p.end_lba, plan.last_usable_lba)
        for a, b in zip(plan.partitions, plan.partitions[1:]):
            self.assertLess(a.end_lba, b.start_lba)

    def test_assemble_and_validate_uefi_gpt_disk_image_and_detect_corruption(self) -> None:
        plan = image.plan_uefi_usb_image(profile="kvm", esp_mb=16, slot_mb=8, data_mb=8)
        with tempfile.TemporaryDirectory(prefix="kest-test-img-", dir="/tmp") as td:
            td_path = Path(td)
            out_img = td_path / "kest-test.img"
            fake_erofs = td_path / "sys.erofs"
            fake_erofs.write_bytes(b"EROFS-STUB-PAYLOAD" * 64)

            res = image.assemble_uefi_disk_image(out_img, plan, system_erofs=fake_erofs)
            self.assertTrue(res["ok"])
            self.assertTrue(out_img.is_file())
            self.assertTrue(Path(res["sha256_file"]).is_file())
            self.assertEqual(res["size_bytes"], plan.total_bytes)

            # Verify pure-Python FAT32 ESP BPB + FSInfo + /EFI/BOOT/BOOTX64.EFI entry exist.
            esp_off = plan.partitions[0].start_lba * image.SECTOR_SIZE
            raw_disk = out_img.read_bytes()
            bpb = raw_disk[esp_off : esp_off + image.SECTOR_SIZE]
            self.assertEqual(bpb[510:512], b"\x55\xAA")
            self.assertEqual(bpb[82:90], b"FAT32   ")
            self.assertIn(b"BOOTX64 EFI", raw_disk[esp_off : esp_off + 2 * 1024 * 1024])

            # Corrupt a single byte in the primary GPT header -> validate_gpt_disk must fail!
            data = bytearray(out_img.read_bytes())
            data[image.SECTOR_SIZE + 60] ^= 0xFF
            out_img.write_bytes(bytes(data))
            with self.assertRaises(ValueError):
                image.validate_gpt_disk(out_img)

    def test_cli_image_dry_run_json_and_hil_doc_present(self) -> None:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cli.main(["image", "--profile", "latitude5420", "--dry-run", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["dry_run"])
        self.assertEqual(parsed["profile"], "latitude5420")
        self.assertEqual(len(parsed["partitions"]), 4)
        self.assertTrue((REPO_ROOT / "docs" / "HARDWARE_LATITUDE_5420.md").is_file())


if __name__ == "__main__":
    unittest.main()

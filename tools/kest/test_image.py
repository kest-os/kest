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

        parser = cli.build_parser()
        parsed_args = parser.parse_args(["image", "--profile", "latitude5420", "--verify-uefi", "--verify-install"])
        self.assertTrue(parsed_args.verify_uefi)
        self.assertTrue(parsed_args.verify_install)

    def test_collect_firmware_and_build_system_erofs_with_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-fw-test-", dir="/tmp") as td:
            td_path = Path(td)
            fake_fw = td_path / "fw"
            (fake_fw / "i915").mkdir(parents=True)
            (fake_fw / "i915" / "tgl_dmc_ver2_12.bin.zst").write_bytes(b"DMC-FW")
            matched = image.collect_firmware_files(
                REPO_ROOT / "kernel" / "latitude5420.toml",
                fw_roots=(fake_fw,),
            )
            self.assertEqual([rel for rel, _ in matched], ["i915/tgl_dmc_ver2_12.bin.zst"])

            fake_mod = td_path / "mods"
            ko_dir = fake_mod / "lib" / "modules" / "6.18.71" / "kernel"
            ko_dir.mkdir(parents=True)
            (ko_dir / "i915.ko").write_bytes(b"FAKE-KO-BYTES")
            erofs_out = td_path / "sys.erofs"
            meta = image.build_system_erofs_image(
                erofs_out,
                profile="kvm",
                modules_dir=fake_mod,
                manifest_path=None,
            )
            self.assertTrue(erofs_out.is_file())
            self.assertEqual(meta["module_count"], 1)
            self.assertEqual(meta["firmware_count"], 0)

    def test_uefi_cmdline_splits_latitude5420_core_tty0_from_kvm_harness(self) -> None:
        lat_cmd = image.build_uefi_cmdline("latitude5420")
        self.assertIn("console=tty0", lat_cmd)
        self.assertIn("KEST_CORE=1", lat_cmd)
        self.assertIn("KEST_TERM=linux", lat_cmd)
        self.assertIn("KEST_SYSTEM_DEV_A=PARTLABEL:KEST_SYS_A", lat_cmd)
        self.assertIn("KEST_DATA_DEV=PARTLABEL:KEST_DATA", lat_cmd)
        self.assertIn("mem_sleep_default=s2idle", lat_cmd)

        kvm_cmd = image.build_uefi_cmdline("kvm")
        self.assertIn("console=ttyS0,115200", kvm_cmd)
        self.assertIn("KEST_ATTACH_SCX=1", kvm_cmd)
        self.assertNotIn("KEST_CORE=1", kvm_cmd)

    def test_base_stage_places_modules_and_firmware_under_usr_lib(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-stage-test-", dir="/tmp") as td:
            td_path = Path(td)
            base_stage = td_path / "core"
            (base_stage / "usr" / "bin").mkdir(parents=True)
            fake_mod = td_path / "mods"
            ko_dir = fake_mod / "lib" / "modules" / "6.18.71" / "kernel"
            ko_dir.mkdir(parents=True)
            (ko_dir / "i915.ko").write_bytes(b"FAKE-KO")
            fake_fw = td_path / "fw"
            (fake_fw / "i915").mkdir(parents=True)
            (fake_fw / "i915" / "tgl_dmc_ver2_12.bin.zst").write_bytes(b"DMC")
            erofs_out = td_path / "sys.erofs"
            with mock.patch.object(
                image,
                "collect_firmware_files",
                return_value=[("i915/tgl_dmc_ver2_12.bin.zst", fake_fw / "i915" / "tgl_dmc_ver2_12.bin.zst")],
            ):
                meta = image.build_system_erofs_image(
                    erofs_out,
                    profile="latitude5420",
                    modules_dir=fake_mod,
                    manifest_path=REPO_ROOT / "kernel" / "latitude5420.toml",
                    base_stage=base_stage,
                )
            self.assertEqual(meta["module_count"], 1)
            self.assertEqual(meta["firmware_count"], 1)
            self.assertTrue((base_stage / "usr" / "lib" / "modules" / "6.18.71" / "kernel" / "i915.ko").is_file())
            self.assertTrue((base_stage / "usr" / "lib" / "firmware" / "i915" / "tgl_dmc_ver2_12.bin.zst").is_file())

    def test_ppm_non_black_pixels_validates_header_and_counts_pixels(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-ppm-test-", dir="/tmp") as td:
            p = Path(td) / "frame.ppm"
            p.write_bytes(b"P6\n2 1\n255\n\x00\x00\x00\xff\x10\x00")
            self.assertEqual(image._ppm_non_black_pixels(p), 1)
            p.write_bytes(b"P6\n2 1\n")
            with self.assertRaises(ValueError):
                image._ppm_non_black_pixels(p)
            p.write_bytes(b"NOTPPM")
            with self.assertRaises(ValueError):
                image._ppm_non_black_pixels(p)


if __name__ == "__main__":
    unittest.main()

"""Fast host-only unit tests for `tools/kest/look.py` (<0.3s, zero QEMU)."""

from __future__ import annotations

import contextlib
import io
import json
import math
from pathlib import Path
import random
import stat
import struct
import sys
import tempfile
import unittest
from unittest import mock
import wave
import zlib

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import look  # noqa: E402
import tier2  # noqa: E402


def _make_pattern_image(width: int = 16, height: int = 12) -> look.RgbImage:
    buf = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            off = (y * width + x) * 3
            buf[off] = (x * 17 + y * 5) & 0xFF
            buf[off + 1] = (y * 23 + 31) & 0xFF
            buf[off + 2] = ((x ^ y) * 19 + 7) & 0xFF
    return look.RgbImage(width=width, height=height, data=bytes(buf))


def _write_samples_wav(
    path: Path,
    samples: list[float],
    *,
    sample_rate: int = 8000,
    channels: int = 1,
    sampwidth: int = 2,
    zero_header_sizes: bool = False,
) -> None:
    raw = bytearray()
    for s in samples:
        s_clamped = max(-1.0, min(1.0, s))
        for _ in range(channels):
            if sampwidth == 1:
                raw.append(max(0, min(255, round(128.0 + 127.0 * s_clamped))))
            elif sampwidth == 2:
                raw.extend(struct.pack("<h", max(-32768, min(32767, round(32767.0 * s_clamped)))))
            else:
                raise ValueError(f"unsupported sampwidth: {sampwidth}")

    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(sample_rate)
        wf.writeframes(bytes(raw))

    if zero_header_sizes:
        data = bytearray(path.read_bytes())
        struct.pack_into("<I", data, 4, 0)
        idx = data.find(b"data")
        assert idx != -1
        struct.pack_into("<I", data, idx + 4, 0)
        path.write_bytes(bytes(data))


def _write_sine_wav(
    path: Path,
    *,
    hz: float | None,
    duration_s: float = 0.25,
    sample_rate: int = 8000,
    channels: int = 1,
    sampwidth: int = 2,
    amplitude: float = 0.7,
    lead_silence_s: float = 0.03,
    trail_silence_s: float = 0.03,
    zero_header_sizes: bool = False,
) -> None:
    lead = int(sample_rate * lead_silence_s)
    active = int(sample_rate * duration_s)
    trail = int(sample_rate * trail_silence_s)

    samples: list[float] = [0.0] * lead
    for i in range(active):
        if hz is None:
            samples.append(0.0)
        else:
            samples.append(amplitude * math.sin(2.0 * math.pi * hz * i / sample_rate))
    samples.extend([0.0] * trail)
    _write_samples_wav(
        path,
        samples,
        sample_rate=sample_rate,
        channels=channels,
        sampwidth=sampwidth,
        zero_header_sizes=zero_header_sizes,
    )


def _encode_ppm(img: look.RgbImage) -> bytes:
    return f"P6\n{img.width} {img.height}\n255\n".encode("ascii") + img.data


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


class TestImageCodecs(unittest.TestCase):
    def test_png_roundtrip_all_filter_types(self) -> None:
        img = _make_pattern_image(24, 18)
        for ftype in (0, 1, 2, 3, 4):
            with self.subTest(filter_type=ftype):
                encoded = look.encode_png(img, filter_type=ftype)
                self.assertTrue(encoded.startswith(look.PNG_SIGNATURE))
                decoded = look.decode_png(encoded)
                self.assertEqual(decoded, img)

    def test_png_rejects_bad_signature_and_corrupted_crc(self) -> None:
        with self.assertRaises(ValueError):
            look.decode_png(b"NOTAPNG" + b"\x00" * 32)

        encoded = bytearray(look.encode_png(_make_pattern_image(4, 4)))
        encoded[16] ^= 0x01
        with self.assertRaisesRegex(ValueError, "CRC mismatch"):
            look.decode_png(bytes(encoded))

    def test_png_rejects_rgba_trns_and_unknown_critical_chunks(self) -> None:
        # RGBA (color_type=6) must be rejected cleanly
        ihdr_rgba = struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0)
        idat_rgba = zlib.compress(b"\x00" + b"\x10\x20\x30\xff" * 2 + b"\x00" + b"\x10\x20\x30\xff" * 2)
        rgba_png = (
            look.PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr_rgba)
            + _png_chunk(b"IDAT", idat_rgba)
            + _png_chunk(b"IEND", b"")
        )
        with self.assertRaisesRegex(ValueError, "color type"):
            look.decode_png(rgba_png)

        # Base valid RGB chunks
        img = _make_pattern_image(4, 4)
        ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
        raw_rows = b"".join(
            b"\x00" + img.data[y * 12 : (y + 1) * 12] for y in range(4)
        )
        idat = zlib.compress(raw_rows)

        # tRNS must be rejected
        trns_png = (
            look.PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"tRNS", b"\x00\x00\x00\x00\x00\x00")
            + _png_chunk(b"IDAT", idat)
            + _png_chunk(b"IEND", b"")
        )
        with self.assertRaisesRegex(ValueError, "tRNS"):
            look.decode_png(trns_png)

        # Unknown critical chunk (uppercase first letter) must be rejected
        crit_png = (
            look.PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"FOOB", b"1234")
            + _png_chunk(b"IDAT", idat)
            + _png_chunk(b"IEND", b"")
        )
        with self.assertRaisesRegex(ValueError, "critical PNG chunk"):
            look.decode_png(crit_png)

        # Benign ancillary chunk (lowercase first letter, e.g. tEXt) is accepted
        anc_png = (
            look.PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"tEXt", b"Software\x00kest")
            + _png_chunk(b"IDAT", idat)
            + _png_chunk(b"IEND", b"")
        )
        self.assertEqual(look.decode_png(anc_png), img)

    def test_ppm_decode_with_comments_and_whitespace_first_pixel(self) -> None:
        pixels = bytes([0x20, 0x0A, 0x09, 0xFF, 0x00, 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
        header = b"P6\n# QEMU screendump comment\n2 2\n# maxval\n255\n"
        img = look.decode_ppm(header + pixels)
        self.assertEqual((img.width, img.height), (2, 2))
        self.assertEqual(img.pixel(0, 0), (0x20, 0x0A, 0x09))
        self.assertEqual(img.pixel(1, 0), (0xFF, 0x00, 0x80))
        self.assertEqual(img.pixel(1, 1), (0x04, 0x05, 0x06))

    def test_ppm_rejects_invalid_magic_or_truncated_payload(self) -> None:
        with self.assertRaises(ValueError):
            look.decode_ppm(b"P3\n1 1\n255\n0 0 0\n")
        with self.assertRaises(ValueError):
            look.decode_ppm(b"P6\n2 2\n255\n\x00\x01\x02")


class TestVisualAssertionsAndDiffSheet(unittest.TestCase):
    def test_same_pass_and_fail(self) -> None:
        base = _make_pattern_image(10, 8)
        ok = look.assert_same(base, base)
        self.assertTrue(ok.passed)
        self.assertEqual(ok.mismatched_pixels, 0)
        self.assertEqual(ok.max_channel_delta, 0)

        mutated = bytearray(base.data)
        for x, delta in ((3, 40), (4, 90)):
            off = (2 * base.width + x) * 3
            mutated[off] = (mutated[off] + delta) & 0xFF
        actual = look.RgbImage(base.width, base.height, bytes(mutated))

        fail = look.assert_same(base, actual)
        self.assertFalse(fail.passed)
        self.assertEqual(fail.mismatched_pixels, 2)
        self.assertGreater(fail.max_channel_delta, 0)
        self.assertIsNotNone(fail.first_mismatch)
        assert fail.first_mismatch is not None
        self.assertEqual((fail.first_mismatch["x"], fail.first_mismatch["y"]), (3, 2))

    def test_same_dimension_mismatch(self) -> None:
        a = _make_pattern_image(8, 6)
        b = _make_pattern_image(6, 8)
        res = look.assert_same(a, b)
        self.assertFalse(res.passed)
        self.assertIn("dimension mismatch", res.error or "")

    def test_pixel_pass_fail_and_bounds(self) -> None:
        img = look.RgbImage(2, 2, bytes([0x10, 0x20, 0x30] + [0x00] * 9))
        p_ok = look.assert_pixel(img, name="origin", x=0, y=0, expected_hex="#102030")
        self.assertTrue(p_ok.passed)

        p_bad = look.assert_pixel(img, name="origin", x=0, y=0, expected_hex="#FF00FF")
        self.assertFalse(p_bad.passed)
        self.assertIn("#102030", p_bad.error or "")

        p_oob = look.assert_pixel(img, name="oob", x=9, y=9, expected_hex="#000000")
        self.assertFalse(p_oob.passed)
        self.assertIn("out of bounds", p_oob.error or "")

    def test_diff_contact_sheet_three_panels_and_png_roundtrip(self) -> None:
        w, h = 10, 6
        exp = look.RgbImage(w, h, bytes([30, 60, 90] * (w * h)))
        act_buf = bytearray(exp.data)
        off = (1 * w + 2) * 3
        act_buf[off : off + 3] = bytes([200, 10, 20])
        act = look.RgbImage(w, h, bytes(act_buf))

        sheet = look.build_diff_contact_sheet(exp, act)
        expected_w = w * 3 + look.DIFF_PANEL_GAP * 2
        self.assertEqual((sheet.width, sheet.height), (expected_w, h))

        p2_x = w + look.DIFF_PANEL_GAP
        p3_x = w * 2 + look.DIFF_PANEL_GAP * 2
        self.assertEqual(sheet.pixel(2, 1), (30, 60, 90))
        self.assertEqual(sheet.pixel(p2_x + 2, 1), (200, 10, 20))
        self.assertEqual(sheet.pixel(p3_x + 2, 1), (0xFF, 0x00, 0xFF))
        self.assertEqual(sheet.pixel(p3_x + 0, 0), (10, 20, 30))

        decoded = look.decode_png(look.encode_png(sheet))
        self.assertEqual(decoded, sheet)


class TestHardenedAudioAnalysis(unittest.TestCase):
    def test_440hz_pass_including_qemu_streaming_wav(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wav_8k = Path(td) / "tone_8k_u8.wav"
            _write_sine_wav(wav_8k, hz=440.0, duration_s=0.4, sample_rate=8000, channels=1, sampwidth=1)
            res_8k = look.analyze_wav(
                wav_8k, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08, expected_duration_ms=400.0
            )
            self.assertTrue(res_8k.passed, msg=str(res_8k))
            self.assertAlmostEqual(res_8k.detected_hz, 440.0, delta=2.0)
            self.assertGreaterEqual(res_8k.spectral_purity, 0.9)
            self.assertGreaterEqual(res_8k.windows_checked, 3)

            wav_qemu = Path(td) / "tone_44k_stereo_zero_hdr.wav"
            _write_sine_wav(
                wav_qemu,
                hz=440.0,
                duration_s=0.4,
                sample_rate=44100,
                channels=2,
                sampwidth=2,
                zero_header_sizes=True,
            )
            res_q = look.analyze_wav(
                wav_qemu, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08, expected_duration_ms=400.0
            )
            self.assertTrue(res_q.passed, msg=str(res_q))
            self.assertAlmostEqual(res_q.detected_hz, 440.0, delta=2.0)
            self.assertGreater(res_q.rms, 0.4)

    def test_660hz_fails_against_440hz_expectation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wav_path = Path(td) / "tone_660.wav"
            _write_sine_wav(wav_path, hz=660.0, sample_rate=8000, channels=1, sampwidth=2)
            res = look.analyze_wav(wav_path, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res.passed)
            self.assertAlmostEqual(res.detected_hz, 660.0, delta=2.0)
            self.assertIn("frequency mismatch", res.error or "")

    def test_silence_and_low_rms_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            silent = Path(td) / "silent.wav"
            _write_sine_wav(silent, hz=None, sample_rate=8000, channels=1, sampwidth=2)
            res_silent = look.analyze_wav(silent, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res_silent.passed)
            self.assertIn("silent", res_silent.error or "")

            quiet = Path(td) / "quiet.wav"
            _write_sine_wav(
                quiet, hz=440.0, sample_rate=8000, channels=1, sampwidth=2, amplitude=0.03
            )
            res_quiet = look.analyze_wav(quiet, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res_quiet.passed)
            self.assertIn("RMS", res_quiet.error or "")

    def test_rejects_5ms_blip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            blip = Path(td) / "blip_5ms.wav"
            _write_sine_wav(blip, hz=440.0, duration_s=0.005, sample_rate=8000, lead_silence_s=0.05, trail_silence_s=0.05)
            res = look.analyze_wav(
                blip, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08, expected_duration_ms=500.0
            )
            self.assertFalse(res.passed)
            self.assertIn("too short", res.error or "")

    def test_rejects_dc_offset_plus_tiny_tone(self) -> None:
        sr = 8000
        samples = [
            0.5 + 0.001 * math.sin(2.0 * math.pi * 440.0 * i / sr)
            for i in range(int(sr * 0.4))
        ]
        with tempfile.TemporaryDirectory() as td:
            dc_wav = Path(td) / "dc_offset.wav"
            _write_samples_wav(dc_wav, samples, sample_rate=sr)
            res = look.analyze_wav(dc_wav, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res.passed)

            # Also test burst DC offset surrounded by zero silence
            burst = [0.0] * 800 + samples + [0.0] * 800
            burst_wav = Path(td) / "dc_burst.wav"
            _write_samples_wav(burst_wav, burst, sample_rate=sr)
            res_burst = look.analyze_wav(burst_wav, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res_burst.passed)

    def test_rejects_660_440_660_frequency_switch(self) -> None:
        sr = 8000
        seg = int(sr * 0.16)
        samples = (
            [0.7 * math.sin(2.0 * math.pi * 660.0 * i / sr) for i in range(seg)]
            + [0.7 * math.sin(2.0 * math.pi * 440.0 * i / sr) for i in range(seg)]
            + [0.7 * math.sin(2.0 * math.pi * 660.0 * i / sr) for i in range(seg)]
        )
        with tempfile.TemporaryDirectory() as td:
            sw = Path(td) / "switch_660_440_660.wav"
            _write_samples_wav(sw, samples, sample_rate=sr)
            res = look.analyze_wav(sw, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res.passed)
            self.assertIn("frequency mismatch", res.error or "")

    def test_rejects_50_percent_dropouts(self) -> None:
        sr = 8000
        chunk = int(sr * 0.04)  # 40ms on, 40ms off across 480ms
        samples: list[float] = []
        for idx in range(12):
            if idx % 2 == 0:
                samples.extend(0.7 * math.sin(2.0 * math.pi * 440.0 * i / sr) for i in range(chunk))
            else:
                samples.extend([0.0] * chunk)
        with tempfile.TemporaryDirectory() as td:
            drop = Path(td) / "dropouts.wav"
            _write_samples_wav(drop, samples, sample_rate=sr)
            res = look.analyze_wav(drop, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res.passed)

    def test_rejects_440_plus_660_dual_tone(self) -> None:
        sr = 8000
        n = int(sr * 0.4)
        # 440 Hz slightly stronger than 660 Hz so dominant peak is 440 Hz (~52.5% energy < 55%)
        samples = [
            0.41 * math.sin(2.0 * math.pi * 440.0 * i / sr)
            + 0.39 * math.sin(2.0 * math.pi * 660.0 * i / sr)
            for i in range(n)
        ]
        with tempfile.TemporaryDirectory() as td:
            dual = Path(td) / "dual_tone.wav"
            _write_samples_wav(dual, samples, sample_rate=sr)
            res = look.analyze_wav(dual, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res.passed)
            self.assertIn("spectral purity", res.error or "")

            # Equal-amplitude 440 + 660 also fails
            equal = Path(td) / "dual_equal.wav"
            _write_samples_wav(
                equal,
                [
                    0.4 * math.sin(2.0 * math.pi * 440.0 * i / sr)
                    + 0.4 * math.sin(2.0 * math.pi * 660.0 * i / sr)
                    for i in range(n)
                ],
                sample_rate=sr,
            )
            res_eq = look.analyze_wav(equal, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res_eq.passed)

    def test_rejects_440_buried_in_white_noise(self) -> None:
        sr = 8000
        n = int(sr * 0.4)
        rng = random.Random(42)
        samples = [
            0.2 * math.sin(2.0 * math.pi * 440.0 * i / sr) + rng.uniform(-0.6, 0.6)
            for i in range(n)
        ]
        with tempfile.TemporaryDirectory() as td:
            noisy = Path(td) / "noisy_440.wav"
            _write_samples_wav(noisy, samples, sample_rate=sr)
            res = look.analyze_wav(noisy, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res.passed)
            self.assertIn("spectral purity", res.error or "")

    def test_empty_and_truncated_wav_give_clean_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td) / "empty.wav"
            empty.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "WAV data is empty / truncated"):
                look.read_wav_mono(empty)
            res = look.analyze_wav(empty, expected_hz=440.0, tolerance_hz=15.0, min_rms=0.08)
            self.assertFalse(res.passed)
            self.assertIn("WAV data is empty / truncated", res.error or "")

            trunc = Path(td) / "trunc.wav"
            trunc.write_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00")
            with self.assertRaisesRegex(ValueError, "WAV data is empty / truncated"):
                look.read_wav_mono(trunc)


class TestStrictSceneTomlAndDiscovery(unittest.TestCase):
    def _write_toml(self, root: Path, crate: str, fname: str, content: str) -> Path:
        p = root / "crates" / crate / "scenes" / fname
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_discover_scenes_prefers_exact_name_over_substring(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_toml(
                root,
                "kest-init",
                "boot_pattern.toml",
                '[scene]\nname = "boot_pattern"\nwidth = 640\nheight = 480\ngolden = "boot_pattern.png"\n',
            )
            self._write_toml(
                root,
                "kest-init",
                "boot_pattern_2.toml",
                '[scene]\nname = "boot_pattern_2"\nwidth = 640\nheight = 480\ngolden = "boot_pattern_2.png"\n',
            )
            exact = look.discover_scenes(root, scene_filter="boot_pattern")
            self.assertEqual([s.name for s in exact], ["boot_pattern"])

            sub = look.discover_scenes(root, scene_filter="pattern")
            self.assertEqual([s.name for s in sub], ["boot_pattern", "boot_pattern_2"])

            none = look.discover_scenes(root, scene_filter="does_not_exist")
            self.assertEqual(none, [])

    def test_rejects_unknown_sections_keys_ranges_audio_incomplete_and_golden_escape(self) -> None:
        bad_tomls = [
            ("unknown top section", '[scene]\nname = "s"\n[bogus]\nx = 1\n'),
            ("unknown scene key", '[scene]\nname = "s"\nextra = 1\n'),
            ("unknown render key", '[scene]\nname = "s"\n[render]\nbogus = "x"\n'),
            ("unknown input key", '[scene]\nname = "s"\n[input]\nbogus = 1\n'),
            ("unknown audio key", '[scene]\nname = "s"\n[audio]\ntone_hz=440\ntone_ms=500\nexpected_hz=440\nbogus=1\n'),
            ("unknown pixel key", '[scene]\nname = "s"\n[[pixels]]\nx=1\ny=1\nrgb="#112233"\nbogus=1\n'),
            ("width <= 0", '[scene]\nname = "s"\nwidth = 0\nheight = 480\n'),
            ("tolerance <= 0", '[scene]\nname = "s"\n[audio]\ntone_hz=440\ntone_ms=500\nexpected_hz=440\ntolerance_hz=0\n'),
            ("nan tolerance", '[scene]\nname = "s"\n[audio]\ntone_hz=440\ntone_ms=500\nexpected_hz=440\ntolerance_hz=nan\n'),
            ("min_rms >= 1", '[scene]\nname = "s"\n[audio]\ntone_hz=440\ntone_ms=500\nexpected_hz=440\nmin_rms=1.0\n'),
            ("partial audio", '[scene]\nname = "s"\n[audio]\ntone_hz=440\n'),
            ("golden traversal", '[scene]\nname = "s"\ngolden = "../escape.png"\n'),
            ("golden absolute", '[scene]\nname = "s"\ngolden = "/tmp/escape.png"\n'),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for label, body in bad_tomls:
                with self.subTest(case=label):
                    p = self._write_toml(root, "demo", "bad.toml", body)
                    with self.assertRaises(ValueError, msg=f"expected failure for {label}"):
                        look.load_scene_spec(p)

    def test_cmd_look_fails_hard_on_zero_scenes_and_invalid_plant_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = look.cmd_look(root, as_json=True)
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["executed"], 0)

            # Scene with neither visual assertions nor [audio]
            self._write_toml(root, "demo", "minimal.toml", '[scene]\nname = "minimal"\n')

            for kw in ({"plant_pixel_bug": True}, {"plant_audio_bug": True}):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = look.cmd_look(root, as_json=True, **kw)
                self.assertEqual(rc, 1)
                self.assertFalse(json.loads(buf.getvalue())["passed"])

            # --update + --plant-pixel-bug rejected
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = look.cmd_look(root, update=True, plant_pixel_bug=True, as_json=True)
            self.assertEqual(rc, 1)


class TestEvaluationUpdateScreendumpAndErrorHandling(unittest.TestCase):
    def _make_spec(self, root: Path, *, with_audio: bool = True) -> look.SceneSpec:
        scenes_dir = root / "crates" / "demo" / "scenes"
        scenes_dir.mkdir(parents=True, exist_ok=True)
        audio_block = (
            "[audio]\ntone_hz = 440\ntone_ms = 300\nexpected_hz = 440\ntolerance_hz = 15\nmin_rms = 0.08\n"
            if with_audio
            else ""
        )
        toml_path = scenes_dir / "s1.toml"
        toml_path.write_text(
            '[scene]\nname = "s1"\nwidth = 4\nheight = 4\ngolden = "s1.png"\n'
            f"{audio_block}"
            '[[pixels]]\nname = "p0"\nx = 0\ny = 0\nrgb = "#102030"\n',
            encoding="utf-8",
        )
        return look.load_scene_spec(toml_path)

    def test_update_refuses_overwrite_on_pixel_or_audio_failure_and_repairs_corrupt_golden(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = self._make_spec(root, with_audio=True)
            assert spec.golden_path is not None
            orig_golden = b"ORIGINAL_GOLDEN_SENTINEL"
            spec.golden_path.write_bytes(orig_golden)

            good_img = look.RgbImage(4, 4, bytes([0x10, 0x20, 0x30] * 16))
            bad_img = look.RgbImage(4, 4, bytes([0xFF, 0x00, 0xFF] * 16))

            good_wav = root / "good.wav"
            _write_sine_wav(good_wav, hz=440.0, duration_s=0.3, sample_rate=8000)
            bad_wav = root / "bad.wav"
            _write_sine_wav(bad_wav, hz=660.0, duration_s=0.3, sample_rate=8000)

            # Pixel failure: MUST NOT overwrite golden
            res_px = look._evaluate_captured_scene(
                root, spec, bad_img, good_wav.read_bytes(),
                update=True, elapsed_ms=10.0, boot_ms=5.0,
                serial_text="", stderr_text="", qemu_cmd=[],
            )
            self.assertFalse(res_px.passed)
            self.assertFalse(res_px.updated)
            self.assertEqual(spec.golden_path.read_bytes(), orig_golden)

            # Audio failure: MUST NOT overwrite golden
            res_au = look._evaluate_captured_scene(
                root, spec, good_img, bad_wav.read_bytes(),
                update=True, elapsed_ms=10.0, boot_ms=5.0,
                serial_text="", stderr_text="", qemu_cmd=[],
            )
            self.assertFalse(res_au.passed)
            self.assertFalse(res_au.updated)
            self.assertEqual(spec.golden_path.read_bytes(), orig_golden)

            # Passing pixels + audio with CORRUPT existing golden -> repairs golden cleanly (0o644)
            res_ok = look._evaluate_captured_scene(
                root, spec, good_img, good_wav.read_bytes(),
                update=True, elapsed_ms=10.0, boot_ms=5.0,
                serial_text="", stderr_text="", qemu_cmd=[],
            )
            self.assertTrue(res_ok.passed, msg=str(res_ok))
            self.assertTrue(res_ok.updated)
            self.assertEqual(look.decode_png(spec.golden_path.read_bytes()), good_img)
            self.assertEqual(stat.S_IMODE(spec.golden_path.stat().st_mode), 0o644)
            self.assertIsNotNone(res_ok.diff_sheet)
            diff_path = Path(res_ok.diff_sheet or "")
            self.assertEqual(diff_path.name, "demo--s1-diff.png")
            self.assertTrue(diff_path.is_file())

            # Clean non-update pass deletes stale diff sheet
            res_clean = look._evaluate_captured_scene(
                root, spec, good_img, good_wav.read_bytes(),
                update=False, elapsed_ms=10.0, boot_ms=5.0,
                serial_text="", stderr_text="", qemu_cmd=[],
            )
            self.assertTrue(res_clean.passed)
            self.assertFalse(diff_path.exists())

    def test_capture_stable_screendump_timeout_names_exact_unmet_condition(self) -> None:
        class FakeQmp:
            def __init__(self, frames: list[look.RgbImage]) -> None:
                self._frames = frames
                self._idx = 0

            def command(self, name: str, args: dict[str, object]) -> None:
                assert name == "screendump"
                frame = self._frames[min(self._idx, len(self._frames) - 1)]
                self._idx += 1
                Path(str(args["filename"])).write_bytes(_encode_ppm(frame))

        black = look.RgbImage(4, 4, bytes(4 * 4 * 3))
        color_a = look.RgbImage(4, 4, bytes([10, 20, 30] * 16))
        color_b = look.RgbImage(4, 4, bytes([40, 50, 60] * 16))
        wrong_dim = look.RgbImage(2, 2, bytes([10, 20, 30] * 4))

        with tempfile.TemporaryDirectory() as td:
            ppm = Path(td) / "f.ppm"
            with self.assertRaisesRegex(TimeoutError, "all-black frame"):
                look._capture_stable_screendump(FakeQmp([black]), ppm, 4, 4, timeout_s=0.02)
            with self.assertRaisesRegex(TimeoutError, "wrong dimensions"):
                look._capture_stable_screendump(FakeQmp([wrong_dim]), ppm, 4, 4, timeout_s=0.02)
            with self.assertRaisesRegex(TimeoutError, "frame unchanged after input"):
                look._capture_stable_screendump(
                    FakeQmp([color_a]), ppm, 4, 4, must_differ_from=color_a, timeout_s=0.02
                )
            with self.assertRaisesRegex(TimeoutError, "did not stabilize"):
                look._capture_stable_screendump(
                    FakeQmp([color_a, color_b, color_a, color_b]), ppm, 4, 4, timeout_s=0.02
                )

    def test_panic_transcript_and_stderr_captured_before_exit_stack_closes_and_sigint_reraises(
        self,
    ) -> None:
        class FakeProc:
            def __init__(self) -> None:
                self.stderr = io.BytesIO(b"qemu-stderr: boom\n")
                self.stdout = io.BytesIO(b"")
                self.terminated = False

            def poll(self) -> int | None:
                return 1 if self.terminated else None

            def kill(self) -> None:
                self.terminated = True

            def wait(self, timeout: float = 5.0) -> int:
                self.terminated = True
                return 1

        class FakeSerial:
            def __init__(self, proc: FakeProc) -> None:
                self.proc = proc
                self.closed = False
                self._text = "KEST_INIT_READY\nKernel panic - not syncing\n"

            def wait_for_marker(self, *_a: object, **_kw: object) -> None:
                raise tier2.KernelCrashError(
                    "panic", matched_patterns=["Kernel panic"], serial_text=self._text
                )

            def drain_to_eof(self, **_kw: object) -> None:
                # Only succeeds if ExitStack has NOT closed serial AND proc was NOT killed yet!
                if not self.closed and not self.proc.terminated:
                    self._text += "Call Trace:\n do_exit+0x10/0x20\n"

            def transcript(self) -> str:
                return self._text

            def close(self) -> None:
                self.closed = True

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec = self._make_spec(root, with_audio=False)
            pool = tier2.MemorySlotPool(slot_dir=root / "slots", max_slots=1)
            kernel_info = {"vmlinuz": str(root / "vmlinuz")}
            initrd_info = {"path": str(root / "initrd.cpio")}

            def fake_launch(stack: contextlib.ExitStack, base_cmd: list[str], **kw: object) -> tuple[object, ...]:
                proc = FakeProc()
                serial = FakeSerial(proc)
                stack.callback(tier2._terminate_qemu_process, proc)
                stack.callback(serial.close)
                state = kw["state"]
                assert isinstance(state, dict)
                state["proc"] = proc
                state["serial"] = serial
                state["cmd"] = list(base_cmd)
                return proc, serial, object(), list(base_cmd), 0.0

            with mock.patch.object(tier2, "_launch_qemu_session", side_effect=fake_launch):
                res = look.run_scene_kvm(
                    root, spec, kernel_info=kernel_info, initrd_info=initrd_info, slot_pool=pool
                )
            self.assertFalse(res.passed)
            self.assertIn("Call Trace:", res.serial_text)
            self.assertIn("qemu-stderr: boom", res.stderr_text)

            # KeyboardInterrupt must propagate cleanly after cleanup
            def fake_launch_sigint(stack: contextlib.ExitStack, base_cmd: list[str], **kw: object) -> tuple[object, ...]:
                proc = FakeProc()
                serial = FakeSerial(proc)
                stack.callback(tier2._terminate_qemu_process, proc)
                stack.callback(serial.close)
                state = kw["state"]
                assert isinstance(state, dict)
                state["proc"] = proc
                state["serial"] = serial
                state["cmd"] = list(base_cmd)
                raise KeyboardInterrupt()

            with mock.patch.object(tier2, "_launch_qemu_session", side_effect=fake_launch_sigint):
                with self.assertRaises(KeyboardInterrupt):
                    look.run_scene_kvm(
                        root, spec, kernel_info=kernel_info, initrd_info=initrd_info, slot_pool=pool
                    )

    def test_per_scene_isolation_and_aggregated_crash_log_prioritizing_panics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("a_pixel_fail", "b_kernel_panic", "c_pass"):
                p = root / "crates" / "demo" / "scenes" / f"{name}.toml"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    f'[scene]\nname = "{name}"\nwidth = 4\nheight = 4\ngolden = "{name}.png"\n',
                    encoding="utf-8",
                )

            stale_crash = tier2.workspace_cache_root(root) / "crash.log"
            stale_crash.parent.mkdir(parents=True, exist_ok=True)
            stale_crash.write_text("STALE_CRASH", encoding="utf-8")

            def fake_run_scene(_root: Path, spec: look.SceneSpec, **_kw: object) -> look.SceneRunResult:
                if spec.name == "a_pixel_fail":
                    return look.SceneRunResult(
                        name=spec.name, crate=spec.crate_name, passed=False, updated=False,
                        elapsed_ms=10.0, boot_ms=5.0, error="pixel mismatch",
                        serial_text="KEST_INIT_READY\n", qemu_cmd=["qemu"],
                    )
                if spec.name == "b_kernel_panic":
                    return look.SceneRunResult(
                        name=spec.name, crate=spec.crate_name, passed=False, updated=False,
                        elapsed_ms=12.0, boot_ms=5.0, error="kernel panic",
                        serial_text="Kernel panic - not syncing\nCall Trace:\n",
                        qemu_cmd=["qemu"],
                    )
                return look.SceneRunResult(
                    name=spec.name, crate=spec.crate_name, passed=True, updated=False,
                    elapsed_ms=8.0, boot_ms=5.0, serial_text="KEST_INIT_READY\n", qemu_cmd=["qemu"],
                )

            fake_kernel = {"version": "6.18.71", "hash": "abc", "cache_hit": True, "system_map": str(root / "none"), "vmlinuz": str(root / "vmlinuz")}
            with (
                mock.patch.object(look.shutil, "which", return_value="/usr/bin/qemu-system-x86_64"),
                mock.patch.object(look.os, "access", return_value=True),
                mock.patch.object(tier2, "query_kernel_info", return_value=fake_kernel),
                mock.patch.object(tier2, "build_kest_init", return_value=(root / "init", 1.0)),
                mock.patch.object(look, "pack_look_initrd", return_value={"path": str(root / "initrd")}),
                mock.patch.object(look, "run_scene_kvm", side_effect=fake_run_scene),
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = look.cmd_look(root, as_json=True)

            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["executed"], 3)
            self.assertEqual(payload["failed"], 2)
            self.assertEqual(payload["crash_log"], str(stale_crash))
            crash_text = stale_crash.read_text(encoding="utf-8")
            self.assertNotIn("STALE_CRASH", crash_text)
            # Kernel panic scene MUST be prioritized as Failure #1 ahead of pixel mismatch
            self.assertIn("Failure #1: look:demo/b_kernel_panic", crash_text)
            self.assertIn("Failure #2: look:demo/a_pixel_fail", crash_text)

    def test_desktop_scene_binary_expected_serial_and_dri_initrd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            scene_toml = root / "crates" / "kest-desktop" / "scenes" / "desk.toml"
            scene_toml.parent.mkdir(parents=True, exist_ok=True)
            scene_toml.write_text(
                '[scene]\nname = "desk"\nbinary = "kest-desktop"\nwidth = 8\nheight = 6\n'
                'golden = "desk.png"\nexpected_serial = "KEST_THEME_SWITCHED mode=light restarts=0"\n',
                encoding="utf-8",
            )
            spec = look.load_scene_spec(scene_toml)
            self.assertEqual(spec.binary, "kest-desktop")
            self.assertEqual(spec.expected_serial, "KEST_THEME_SWITCHED mode=light restarts=0")

            # Missing expected_serial fails evaluation AND refuses --update golden write!
            img = _make_pattern_image(8, 6)
            res_missing = look._evaluate_captured_scene(
                root,
                spec,
                img,
                None,
                update=True,
                elapsed_ms=5.0,
                boot_ms=2.0,
                serial_text="KEST_INIT_READY\n",
                stderr_text="",
                qemu_cmd=["qemu"],
            )
            self.assertFalse(res_missing.passed)
            self.assertFalse(res_missing.updated)
            self.assertIn("expected serial marker", res_missing.error or "")
            assert spec.golden_path is not None
            self.assertFalse(spec.golden_path.exists())

            # Present expected_serial allows --update to write golden PNG
            res_ok = look._evaluate_captured_scene(
                root,
                spec,
                img,
                None,
                update=True,
                elapsed_ms=5.0,
                boot_ms=2.0,
                serial_text="KEST_THEME_SWITCHED mode=light restarts=0\n",
                stderr_text="",
                qemu_cmd=["qemu"],
            )
            self.assertTrue(res_ok.passed)
            self.assertTrue(res_ok.updated)
            self.assertTrue(spec.golden_path.is_file())

            # Reject unknown binary names and empty expected_serial
            bad_bin = root / "bad_bin.toml"
            bad_bin.write_text('[scene]\nname = "x"\nbinary = "unknown-bin"\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "binary"):
                look.load_scene_spec(bad_bin)

            bad_es = root / "bad_es.toml"
            bad_es.write_text('[scene]\nname = "x"\nexpected_serial = "   "\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "expected_serial"):
                look.load_scene_spec(bad_es)

            # pack_look_initrd includes /dev/dri/card0 for virtio-gpu DRM/KMS scanout
            fake_bin = root / "kest-desktop"
            fake_bin.write_bytes(b"\x7fELFdesktop")
            initrd = look.pack_look_initrd(fake_bin, root / "initrds")
            raw_cpio = Path(initrd["path"]).read_bytes()
            self.assertIn(b"dev/dri/card0\x00", raw_cpio)

            # desktop_scenes_passed only counts the required Phase 2 scenes, not arbitrary scenes
            self.assertEqual(
                look.REQUIRED_DESKTOP_SCENES,
                frozenset(
                    {
                        "desktop_dark_shell",
                        "desktop_live_theme_switch",
                        "desktop_launcher_and_tiling",
                    }
                ),
            )


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tier 2 visual & audio verification harness (`./kest look`).

Zero third-party dependencies (Python 3.11+ standard library only).
Drives QEMU/KVM (`virtio-gpu-pci`, `virtio-keyboard-pci`, `virtio-sound-pci`)
via QMP, asserts exact rendered frames (`same`) and pixel probes (`pixel`),
generates 3-panel side-by-side PNG diff contact sheets on failure or `--update`,
and verifies audio tones (`hear`) from QEMU WAV captures.
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass, field
import hashlib
import io
import json
import math
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import time
from typing import Any
import wave
import zlib

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import common  # noqa: E402
import tier2  # noqa: E402

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
DIFF_PANEL_GAP = 4
LOOK_VM_MEM_MB = 256
MIN_SPECTRAL_PURITY = 0.55
MIN_ACTIVE_DURATION_FRACTION = 0.5
MIN_ABSOLUTE_ACTIVE_MS = 30.0
_GAP_RGB = (0x40, 0x40, 0x40)
_DIFF_HIGHLIGHT_RGB = (0xFF, 0x00, 0xFF)

_ALLOWED_TOP_SECTIONS = frozenset({"scene", "render", "input", "audio", "pixels"})
_ALLOWED_SCENE_KEYS = frozenset(
    {"name", "description", "width", "height", "golden", "binary", "expected_serial"}
)
_ALLOWED_SCENE_BINARIES = frozenset({"kest-init", "kest-desktop"})
REQUIRED_DESKTOP_SCENES = frozenset(
    {
        "desktop_dark_shell",
        "desktop_live_theme_switch",
        "desktop_launcher_and_tiling",
    }
)
_ALLOWED_RENDER_KEYS = frozenset({"mode", "bug_mode"})
_ALLOWED_INPUT_KEYS = frozenset({"qcode", "expected_keycode"})
_ALLOWED_AUDIO_KEYS = frozenset(
    {"tone_hz", "tone_ms", "bug_tone_hz", "expected_hz", "tolerance_hz", "min_rms"}
)
_ALLOWED_PIXEL_KEYS = frozenset({"name", "x", "y", "rgb"})


def _atomic_write_file(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    """Atomically write `data` to `path` with explicit POSIX permissions (default 0o644)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# Pure-Python RGB image, PPM (P6) decoder, PNG encoder/decoder & diff sheet
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RgbImage:
    """In-memory 8-bit RGB image (`len(data) == width * height * 3`)."""

    width: int
    height: int
    data: bytes

    def __post_init__(self) -> None:
        if self.width <= 0 or self.height <= 0:
            raise ValueError(f"invalid image dimensions: {self.width}x{self.height}")
        expected = self.width * self.height * 3
        if len(self.data) != expected:
            raise ValueError(
                f"RGB buffer size mismatch: expected {expected} bytes for "
                f"{self.width}x{self.height}, got {len(self.data)}"
            )

    def pixel(self, x: int, y: int) -> tuple[int, int, int]:
        if not (0 <= x < self.width and 0 <= y < self.height):
            raise IndexError(
                f"pixel ({x}, {y}) out of bounds for {self.width}x{self.height}"
            )
        off = (y * self.width + x) * 3
        return (self.data[off], self.data[off + 1], self.data[off + 2])


def parse_hex_rgb(spec: str) -> tuple[int, int, int]:
    """Parse `#RRGGBB` into an `(r, g, b)` tuple."""
    s = spec.strip()
    if len(s) != 7 or not s.startswith("#"):
        raise ValueError(f"expected #RRGGBB color string, got {spec!r}")
    try:
        return (int(s[1:3], 16), int(s[3:5], 16), int(s[5:7], 16))
    except ValueError as exc:
        raise ValueError(f"invalid hex RGB color {spec!r}") from exc


def format_hex_rgb(rgb: tuple[int, int, int]) -> str:
    return f"#{rgb[0]:02X}{rgb[1]:02X}{rgb[2]:02X}"


def decode_ppm(raw: bytes) -> RgbImage:
    """Decode binary PPM (`P6`, maxval 255) produced by QEMU QMP `screendump`."""
    n = len(raw)
    pos = 0
    tokens: list[bytes] = []

    def is_ws(b: int) -> bool:
        return b in (9, 10, 11, 12, 13, 32)

    while len(tokens) < 4:
        while pos < n and is_ws(raw[pos]):
            pos += 1
        if pos >= n:
            raise ValueError("truncated PPM header")
        if raw[pos] == ord("#"):
            nl = raw.find(b"\n", pos)
            if nl == -1:
                raise ValueError("unterminated PPM comment")
            pos = nl + 1
            continue
        start = pos
        while pos < n and not is_ws(raw[pos]) and raw[pos] != ord("#"):
            pos += 1
        tokens.append(raw[start:pos])

    if tokens[0] != b"P6":
        raise ValueError(f"unsupported PPM magic: {tokens[0]!r} (expected b'P6')")
    try:
        width = int(tokens[1])
        height = int(tokens[2])
        maxval = int(tokens[3])
    except ValueError as exc:
        raise ValueError(f"invalid PPM header numbers: {tokens[1:]!r}") from exc
    if maxval != 255:
        raise ValueError(f"unsupported PPM maxval: {maxval} (expected 255)")
    if pos >= n or not is_ws(raw[pos]):
        raise ValueError("missing single whitespace delimiter after PPM maxval")
    # PPM specification: exactly ONE whitespace byte follows maxval before raw RGB bytes.
    pos += 1
    expected = width * height * 3
    payload = raw[pos:]
    if len(payload) != expected:
        raise ValueError(
            f"PPM pixel payload size mismatch: expected {expected} bytes for "
            f"{width}x{height}, got {len(payload)}"
        )
    return RgbImage(width=width, height=height, data=payload)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _apply_png_filter_row(
    row: bytes | memoryview,
    prev: bytes | memoryview,
    filter_type: int,
    bpp: int,
) -> bytes:
    stride = len(row)
    if filter_type == 0:
        return b"\x00" + bytes(row)
    out = bytearray(1 + stride)
    out[0] = filter_type
    if filter_type == 1:  # Sub
        for i in range(stride):
            left = row[i - bpp] if i >= bpp else 0
            out[i + 1] = (row[i] - left) & 0xFF
    elif filter_type == 2:  # Up
        for i in range(stride):
            out[i + 1] = (row[i] - prev[i]) & 0xFF
    elif filter_type == 3:  # Average
        for i in range(stride):
            left = row[i - bpp] if i >= bpp else 0
            out[i + 1] = (row[i] - ((left + prev[i]) >> 1)) & 0xFF
    elif filter_type == 4:  # Paeth
        for i in range(stride):
            left = row[i - bpp] if i >= bpp else 0
            up = prev[i]
            up_left = prev[i - bpp] if i >= bpp else 0
            out[i + 1] = (row[i] - _paeth_predictor(left, up, up_left)) & 0xFF
    else:
        raise ValueError(f"unsupported PNG filter type: {filter_type}")
    return bytes(out)


def encode_png(img: RgbImage, *, filter_type: int = 0) -> bytes:
    """Encode an 8-bit RGB `RgbImage` to PNG bytes (filter types 0..4 supported)."""
    if filter_type not in (0, 1, 2, 3, 4):
        raise ValueError(f"unsupported PNG filter type: {filter_type}")
    ihdr = struct.pack(">IIBBBBB", img.width, img.height, 8, 2, 0, 0, 0)
    stride = img.width * 3
    mv = memoryview(img.data)
    if filter_type == 0:
        scanlines = b"".join(
            b"\x00" + bytes(mv[y * stride : (y + 1) * stride])
            for y in range(img.height)
        )
    else:
        prev: bytes | memoryview = bytes(stride)
        rows: list[bytes] = []
        for y in range(img.height):
            row = mv[y * stride : (y + 1) * stride]
            rows.append(_apply_png_filter_row(row, prev, filter_type, 3))
            prev = row
        scanlines = b"".join(rows)

    compressed = zlib.compress(scanlines, level=6)
    return (
        PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def decode_png(raw: bytes) -> RgbImage:
    """Decode an 8-bit RGB (`color_type == 2`) non-interlaced PNG with filter types 0..4.

    Strictly rejects alpha (`color_type != 2`), `tRNS`, and unknown critical chunks.
    """
    if not raw.startswith(PNG_SIGNATURE):
        raise ValueError("invalid PNG signature")
    pos = len(PNG_SIGNATURE)
    n = len(raw)

    width = height = bit_depth = color_type = 0
    saw_ihdr = False
    saw_iend = False
    idat_chunks: list[bytes] = []

    while pos < n:
        if pos + 12 > n:
            raise ValueError("truncated PNG chunk header")
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > n:
            raise ValueError(f"truncated PNG chunk {ctype!r}")
        chunk_data = raw[data_start:data_end]
        expected_crc = struct.unpack(">I", raw[data_end:crc_end])[0]
        actual_crc = zlib.crc32(ctype + chunk_data) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError(
                f"PNG CRC mismatch in {ctype!r}: expected 0x{expected_crc:08x}, "
                f"got 0x{actual_crc:08x}"
            )
        pos = crc_end

        if ctype == b"IHDR":
            if saw_ihdr:
                raise ValueError("duplicate PNG IHDR chunk")
            if length != 13:
                raise ValueError(f"invalid IHDR length: {length}")
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(
                ">IIBBBBB", chunk_data
            )
            if width == 0 or height == 0:
                raise ValueError(f"invalid PNG dimensions: {width}x{height}")
            if bit_depth != 8:
                raise ValueError(f"unsupported PNG bit depth: {bit_depth} (expected 8)")
            if color_type != 2:
                raise ValueError(
                    f"unsupported PNG color type: {color_type} (expected 2=8-bit RGB)"
                )
            if comp != 0 or flt != 0 or interlace != 0:
                raise ValueError(
                    f"unsupported PNG compression/filter/interlace: {comp}/{flt}/{interlace}"
                )
            saw_ihdr = True
        elif ctype == b"IDAT":
            if not saw_ihdr:
                raise ValueError("PNG IDAT before IHDR")
            idat_chunks.append(chunk_data)
        elif ctype == b"IEND":
            saw_iend = True
            break
        elif ctype == b"tRNS":
            raise ValueError("unsupported PNG transparency chunk: b'tRNS'")
        else:
            # PNG spec: critical chunks have an uppercase ASCII first letter (bit 5 == 0).
            if 65 <= ctype[0] <= 90:
                raise ValueError(f"unsupported critical PNG chunk: {ctype!r}")

    if not saw_ihdr or not saw_iend or not idat_chunks:
        raise ValueError("incomplete PNG (missing IHDR, IDAT, or IEND)")

    bpp = 3
    stride = width * bpp
    try:
        decompressed = zlib.decompress(b"".join(idat_chunks))
    except zlib.error as exc:
        raise ValueError(f"corrupt PNG IDAT zlib stream: {exc}") from exc
    expected_len = height * (1 + stride)
    if len(decompressed) != expected_len:
        raise ValueError(
            f"PNG scanline buffer mismatch: expected {expected_len}, got {len(decompressed)}"
        )

    out_rgb = bytearray(width * height * 3)
    prev = bytearray(stride)
    dec_mv = memoryview(decompressed)

    for y in range(height):
        row_start = y * (1 + stride)
        ftype = dec_mv[row_start]
        src = dec_mv[row_start + 1 : row_start + 1 + stride]

        if ftype == 0:
            recon = bytearray(src)
        elif ftype == 1:  # Sub
            recon = bytearray(stride)
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                recon[i] = (src[i] + left) & 0xFF
        elif ftype == 2:  # Up
            recon = bytearray((src[i] + prev[i]) & 0xFF for i in range(stride))
        elif ftype == 3:  # Average
            recon = bytearray(stride)
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                recon[i] = (src[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            recon = bytearray(stride)
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                recon[i] = (src[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        else:
            raise ValueError(f"unsupported PNG scanline filter type: {ftype}")

        dst_base = y * stride
        out_rgb[dst_base : dst_base + stride] = recon
        prev = recon

    return RgbImage(width=width, height=height, data=bytes(out_rgb))


# ---------------------------------------------------------------------------
# Visual assertions (`same`, `pixel`) & 3-panel diff contact sheet
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SameResult:
    passed: bool
    mismatched_pixels: int
    total_pixels: int
    max_channel_delta: int
    first_mismatch: dict[str, Any] | None = None
    error: str | None = None


def assert_same(expected: RgbImage, actual: RgbImage) -> SameResult:
    """Exact pixel-by-pixel match between expected golden image and actual frame."""
    total_pixels = actual.width * actual.height
    if expected.width != actual.width or expected.height != actual.height:
        return SameResult(
            passed=False,
            mismatched_pixels=total_pixels,
            total_pixels=total_pixels,
            max_channel_delta=255,
            first_mismatch=None,
            error=(
                f"dimension mismatch: expected {expected.width}x{expected.height}, "
                f"got {actual.width}x{actual.height}"
            ),
        )
    if expected.data == actual.data:
        return SameResult(
            passed=True,
            mismatched_pixels=0,
            total_pixels=total_pixels,
            max_channel_delta=0,
        )

    exp_d = expected.data
    act_d = actual.data
    w = actual.width
    mismatched = 0
    max_delta = 0
    first: dict[str, Any] | None = None

    for idx in range(0, len(exp_d), 3):
        er, eg, eb = exp_d[idx], exp_d[idx + 1], exp_d[idx + 2]
        ar, ag, ab = act_d[idx], act_d[idx + 1], act_d[idx + 2]
        if er != ar or eg != ag or eb != ab:
            mismatched += 1
            d = max(abs(er - ar), abs(eg - ag), abs(eb - ab))
            if d > max_delta:
                max_delta = d
            if first is None:
                px = idx // 3
                first = {
                    "x": px % w,
                    "y": px // w,
                    "expected": format_hex_rgb((er, eg, eb)),
                    "actual": format_hex_rgb((ar, ag, ab)),
                }

    err = (
        f"{mismatched}/{total_pixels} pixels differ (max_delta={max_delta}, "
        f"first at ({first['x']},{first['y']}): expected {first['expected']} got {first['actual']})"
        if first
        else f"{mismatched}/{total_pixels} pixels differ"
    )
    return SameResult(
        passed=False,
        mismatched_pixels=mismatched,
        total_pixels=total_pixels,
        max_channel_delta=max_delta,
        first_mismatch=first,
        error=err,
    )


@dataclass(frozen=True)
class PixelResult:
    name: str
    x: int
    y: int
    expected: str
    actual: str
    passed: bool
    error: str | None = None


def assert_pixel(
    actual: RgbImage, *, name: str, x: int, y: int, expected_hex: str
) -> PixelResult:
    """Assert exact RGB match at `(x, y)`."""
    exp_rgb = parse_hex_rgb(expected_hex)
    norm_exp = format_hex_rgb(exp_rgb)
    if not (0 <= x < actual.width and 0 <= y < actual.height):
        return PixelResult(
            name=name,
            x=x,
            y=y,
            expected=norm_exp,
            actual="<out-of-bounds>",
            passed=False,
            error=f"pixel ({x},{y}) out of bounds for {actual.width}x{actual.height}",
        )
    act_rgb = actual.pixel(x, y)
    norm_act = format_hex_rgb(act_rgb)
    ok = act_rgb == exp_rgb
    return PixelResult(
        name=name,
        x=x,
        y=y,
        expected=norm_exp,
        actual=norm_act,
        passed=ok,
        error=None if ok else f"{name} at ({x},{y}): expected {norm_exp}, got {norm_act}",
    )


def build_diff_contact_sheet(
    expected: RgbImage,
    actual: RgbImage,
    *,
    gap: int = DIFF_PANEL_GAP,
) -> RgbImage:
    """Build a 3-panel side-by-side PNG image: `Expected | Actual | Diff`.

    Changed pixels are highlighted in `#FF00FF`; unchanged pixels are dimmed to 1/3.
    """
    panel_w = max(expected.width, actual.width)
    panel_h = max(expected.height, actual.height)
    out_w = panel_w * 3 + gap * 2
    out_h = panel_h
    out = bytearray(out_w * out_h * 3)

    gap_bytes = bytes(_GAP_RGB) * gap
    exp_d = expected.data
    act_d = actual.data
    ew, eh = expected.width, expected.height
    aw, ah = actual.width, actual.height
    same_dims = ew == aw == panel_w and eh == ah == panel_h

    for y in range(panel_h):
        row_out = y * out_w * 3
        p1_off = row_out
        p2_off = row_out + (panel_w + gap) * 3
        p3_off = row_out + (panel_w * 2 + gap * 2) * 3

        out[p1_off + panel_w * 3 : p2_off] = gap_bytes
        out[p2_off + panel_w * 3 : p3_off] = gap_bytes

        if same_dims:
            r_start = y * panel_w * 3
            r_end = r_start + panel_w * 3
            e_row = exp_d[r_start:r_end]
            a_row = act_d[r_start:r_end]
            out[p1_off : p1_off + panel_w * 3] = e_row
            out[p2_off : p2_off + panel_w * 3] = a_row
            if e_row == a_row:
                diff_row = bytes(b // 3 for b in a_row)
                out[p3_off : p3_off + panel_w * 3] = diff_row
            else:
                diff_row_ba = bytearray(panel_w * 3)
                for i in range(0, panel_w * 3, 3):
                    if (
                        e_row[i] != a_row[i]
                        or e_row[i + 1] != a_row[i + 1]
                        or e_row[i + 2] != a_row[i + 2]
                    ):
                        diff_row_ba[i] = _DIFF_HIGHLIGHT_RGB[0]
                        diff_row_ba[i + 1] = _DIFF_HIGHLIGHT_RGB[1]
                        diff_row_ba[i + 2] = _DIFF_HIGHLIGHT_RGB[2]
                    else:
                        diff_row_ba[i] = a_row[i] // 3
                        diff_row_ba[i + 1] = a_row[i + 1] // 3
                        diff_row_ba[i + 2] = a_row[i + 2] // 3
                out[p3_off : p3_off + panel_w * 3] = diff_row_ba
        else:
            for x in range(panel_w):
                in_e = x < ew and y < eh
                in_a = x < aw and y < ah
                if in_e:
                    eo = (y * ew + x) * 3
                    er, eg, eb = exp_d[eo], exp_d[eo + 1], exp_d[eo + 2]
                else:
                    er = eg = eb = 0
                if in_a:
                    ao = (y * aw + x) * 3
                    ar, ag, ab = act_d[ao], act_d[ao + 1], act_d[ao + 2]
                else:
                    ar = ag = ab = 0
                xo = x * 3
                out[p1_off + xo : p1_off + xo + 3] = bytes((er, eg, eb))
                out[p2_off + xo : p2_off + xo + 3] = bytes((ar, ag, ab))
                if not (in_e and in_a) or (er, eg, eb) != (ar, ag, ab):
                    out[p3_off + xo : p3_off + xo + 3] = bytes(_DIFF_HIGHLIGHT_RGB)
                else:
                    out[p3_off + xo : p3_off + xo + 3] = bytes((ar // 3, ag // 3, ab // 3))

    return RgbImage(width=out_w, height=out_h, data=bytes(out))


# ---------------------------------------------------------------------------
# Pure-Python WAV decoder & hardened multi-window frequency/purity analyzer (`hear`)
# ---------------------------------------------------------------------------


def _normalize_wav_bytes(raw: bytes) -> bytes:
    """Fix up unfinalized RIFF/data sizes (`0`) written by QEMU's `-audiodev wav`."""
    if len(raw) < 44 or raw[0:4] != b"RIFF" or raw[8:12] != b"WAVE":
        return raw
    buf = bytearray(raw)
    riff_size = struct.unpack_from("<I", buf, 4)[0]
    if riff_size == 0:
        struct.pack_into("<I", buf, 4, len(buf) - 8)
    pos = 12
    while pos + 8 <= len(buf):
        cid = bytes(buf[pos : pos + 4])
        csize = struct.unpack_from("<I", buf, pos + 4)[0]
        if cid == b"data":
            if csize == 0:
                struct.pack_into("<I", buf, pos + 4, len(buf) - (pos + 8))
            break
        if csize == 0:
            break
        pos += 8 + csize + (csize & 1)
    return bytes(buf)


def read_wav_mono(wav_path: Path) -> tuple[int, list[float]]:
    """Read a PCM WAV file and return `(sample_rate, normalized_mono_samples [-1..1])`."""
    raw_bytes = wav_path.read_bytes()
    if len(raw_bytes) < 44:
        raise ValueError("WAV data is empty / truncated")
    normalized = _normalize_wav_bytes(raw_bytes)
    try:
        with wave.open(io.BytesIO(normalized), "rb") as wf:
            n_channels = wf.getnchannels()
            sampwidth = wf.getsampwidth()
            sample_rate = wf.getframerate()
            n_frames = wf.getnframes()
            raw = wf.readframes(n_frames)
    except (EOFError, wave.Error, struct.error) as exc:
        raise ValueError(f"WAV data is empty / truncated ({exc})") from exc

    if n_channels < 1 or sample_rate < 1:
        raise ValueError(f"invalid WAV parameters: channels={n_channels}, rate={sample_rate}")
    if sampwidth not in (1, 2, 4):
        raise ValueError(f"unsupported WAV sample width: {sampwidth} bytes")
    expected_bytes = n_frames * n_channels * sampwidth
    if expected_bytes == 0 or len(raw) < expected_bytes:
        raise ValueError("WAV data is empty / truncated")

    total_vals = len(raw) // sampwidth
    if sampwidth == 1:
        vals = [(b - 128.0) / 128.0 for b in raw]
    elif sampwidth == 2:
        unpacked = struct.unpack(f"<{total_vals}h", raw[: total_vals * 2])
        vals = [v / 32768.0 for v in unpacked]
    else:
        unpacked = struct.unpack(f"<{total_vals}i", raw[: total_vals * 4])
        vals = [v / 2147483648.0 for v in unpacked]

    if n_channels == 1:
        return sample_rate, vals

    mono_frames = len(vals) // n_channels
    inv_ch = 1.0 / n_channels
    mono = [
        sum(vals[i * n_channels : (i + 1) * n_channels]) * inv_ch
        for i in range(mono_frames)
    ]
    return sample_rate, mono


def _subtract_dc(samples: list[float]) -> list[float]:
    if not samples:
        return []
    mean = sum(samples) / len(samples)
    return [s - mean for s in samples]


def _trim_silence(
    samples: list[float],
    sample_rate: int,
    *,
    threshold: float = 0.015,
) -> list[float]:
    """Trim leading and trailing silent regions from DC-removed mono samples."""
    n = len(samples)
    if n == 0:
        return []
    first = -1
    for i, s in enumerate(samples):
        if abs(s) >= threshold:
            first = i
            break
    if first == -1:
        return []
    last = n - 1
    for i in range(n - 1, first - 1, -1):
        if abs(samples[i]) >= threshold:
            last = i
            break
    trimmed = samples[first : last + 1]
    # Trim up to 10ms of startup/teardown click transients if plenty of signal remains.
    margin = int(sample_rate * 0.01)
    if margin > 0 and len(trimmed) > margin * 6:
        trimmed = trimmed[margin:-margin]
    return trimmed


def _fft_radix2(signal: list[float]) -> list[complex]:
    """Iterative in-place radix-2 Cooley-Tukey FFT (`len(signal)` must be a power of 2)."""
    n = len(signal)
    a = [complex(x, 0.0) for x in signal]

    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]

    length = 2
    while length <= n:
        ang = -2.0 * math.pi / length
        wlen = complex(math.cos(ang), math.sin(ang))
        half = length >> 1
        for start in range(0, n, length):
            w = 1.0 + 0.0j
            for k in range(half):
                u = a[start + k]
                v = a[start + k + half] * w
                a[start + k] = u + v
                a[start + k + half] = u - v
                w *= wlen
        length <<= 1
    return a


def _goertzel_magnitude(windowed: list[float], sample_rate: float, freq_hz: float) -> float:
    """Compute DFT magnitude at an arbitrary frequency `freq_hz` via Goertzel's algorithm."""
    omega = 2.0 * math.pi * freq_hz / sample_rate
    coeff = 2.0 * math.cos(omega)
    s_prev = 0.0
    s_prev2 = 0.0
    for x in windowed:
        s = x + coeff * s_prev - s_prev2
        s_prev2 = s_prev
        s_prev = s
    real = s_prev - s_prev2 * math.cos(omega)
    imag = s_prev2 * math.sin(omega)
    return math.hypot(real, imag)


def _analyze_window(
    samples: list[float],
    sample_rate: int,
    *,
    tolerance_hz: float = 15.0,
    min_hz: float = 20.0,
) -> tuple[float, float, float]:
    """Return `(rms, detected_hz, spectral_purity)` for a single audio window."""
    if len(samples) < 16 or sample_rate <= 0:
        return 0.0, 0.0, 0.0

    centered = _subtract_dc(samples)
    rms = math.sqrt(sum(s * s for s in centered) / len(centered))
    if rms <= 1e-12:
        return 0.0, 0.0, 0.0

    # Cap per-window FFT size to 8192 samples from window center.
    max_win = 8192
    if len(centered) > max_win:
        start = (len(centered) - max_win) // 2
        seg = centered[start : start + max_win]
    else:
        seg = centered

    n_seg = len(seg)
    denom = float(n_seg - 1)
    windowed = [
        seg[i] * (0.5 * (1.0 - math.cos(2.0 * math.pi * i / denom)))
        for i in range(n_seg)
    ]

    n_fft = 1
    while n_fft < max(n_seg, 2048):
        n_fft <<= 1
    padded = windowed + [0.0] * (n_fft - n_seg)

    spec = _fft_radix2(padded)
    half = n_fft // 2
    min_bin = max(1, int(math.ceil(min_hz * n_fft / sample_rate)))
    if min_bin >= half:
        return rms, 0.0, 0.0

    powers = [c.real * c.real + c.imag * c.imag for c in spec[:half]]
    total_ac_energy = sum(powers[1:])
    if total_ac_energy <= 1e-24:
        return rms, 0.0, 0.0

    peak_k = max(range(min_bin, half), key=lambda k: powers[k])
    if powers[peak_k] <= 1e-24:
        return rms, 0.0, 0.0

    # Spectral purity: fraction of AC energy within `+/- max(tolerance_hz, 2 unpadded bins)`
    # around the detected peak (at least +/- 2 FFT bins).
    bin_hz = sample_rate / n_fft
    main_lobe_hz = 2.0 * sample_rate / n_seg
    band_hz = max(tolerance_hz, min(main_lobe_hz, max(tolerance_hz, 30.0)))
    band_bins = max(2, int(math.ceil(band_hz / bin_hz)))
    lo_bin = max(1, peak_k - band_bins)
    hi_bin = min(half - 1, peak_k + band_bins)
    peak_band_energy = sum(powers[lo_bin : hi_bin + 1])
    purity = peak_band_energy / total_ac_energy

    # Parabolic interpolation on magnitudes around peak bin for initial sub-Hz estimate.
    if 1 <= peak_k < half - 1:
        y1 = math.sqrt(powers[peak_k - 1])
        y2 = math.sqrt(powers[peak_k])
        y3 = math.sqrt(powers[peak_k + 1])
        denom_p = y1 - 2.0 * y2 + y3
        delta = 0.5 * (y1 - y3) / denom_p if abs(denom_p) > 1e-12 else 0.0
        delta = max(-0.5, min(0.5, delta))
    else:
        delta = 0.0
    f_coarse = (peak_k + delta) * bin_hz

    # Fine Goertzel parabolic refinement directly on the unpadded Hann-windowed signal.
    step = max(0.5, bin_hz * 0.25)
    f_lo = max(min_hz, f_coarse - step)
    f_hi = min(sample_rate / 2.0 - 1.0, f_coarse + step)
    if f_hi <= f_lo:
        return rms, round(f_coarse, 2), round(purity, 4)

    m_lo = _goertzel_magnitude(windowed, float(sample_rate), f_lo)
    m_mid = _goertzel_magnitude(windowed, float(sample_rate), f_coarse)
    m_hi = _goertzel_magnitude(windowed, float(sample_rate), f_hi)
    denom_g = m_lo - 2.0 * m_mid + m_hi
    if abs(denom_g) > 1e-12 and m_mid >= m_lo and m_mid >= m_hi:
        fine_delta = max(-0.5, min(0.5, 0.5 * (m_lo - m_hi) / denom_g))
        f_est = f_coarse + fine_delta * step
    else:
        f_est = f_coarse
    return rms, round(f_est, 2), round(purity, 4)


def detect_dominant_frequency(
    samples: list[float],
    sample_rate: int,
    *,
    min_hz: float = 20.0,
) -> float:
    """Detect dominant tone frequency (Hz) via Hann-windowed FFT + Goertzel refinement."""
    _, freq_hz, _ = _analyze_window(samples, sample_rate, min_hz=min_hz)
    return freq_hz


@dataclass(frozen=True)
class AudioResult:
    passed: bool
    expected_hz: float
    tolerance_hz: float
    detected_hz: float
    rms: float
    min_rms: float
    sample_rate: int
    total_samples: int
    active_samples: int
    active_ms: float = 0.0
    spectral_purity: float = 0.0
    windows_checked: int = 0
    error: str | None = None


def analyze_wav(
    wav_path: Path,
    *,
    expected_hz: float,
    tolerance_hz: float,
    min_rms: float = 0.05,
    expected_duration_ms: float | None = None,
    min_purity: float = MIN_SPECTRAL_PURITY,
) -> AudioResult:
    """Assert sustained, spectrally pure, non-silent audio matching `expected_hz +/- tolerance_hz`."""
    if not wav_path.is_file():
        return AudioResult(
            passed=False,
            expected_hz=expected_hz,
            tolerance_hz=tolerance_hz,
            detected_hz=0.0,
            rms=0.0,
            min_rms=min_rms,
            sample_rate=0,
            total_samples=0,
            active_samples=0,
            error=f"WAV capture missing: {wav_path}",
        )
    try:
        sample_rate, mono = read_wav_mono(wav_path)
    except ValueError as exc:
        return AudioResult(
            passed=False,
            expected_hz=expected_hz,
            tolerance_hz=tolerance_hz,
            detected_hz=0.0,
            rms=0.0,
            min_rms=min_rms,
            sample_rate=0,
            total_samples=0,
            active_samples=0,
            error=str(exc),
        )

    # Subtract global DC offset BEFORE silence trimming & RMS so DC bias cannot fake loudness.
    ac_mono = _subtract_dc(mono)
    active = _trim_silence(ac_mono, sample_rate)
    if not active:
        return AudioResult(
            passed=False,
            expected_hz=expected_hz,
            tolerance_hz=tolerance_hz,
            detected_hz=0.0,
            rms=0.0,
            min_rms=min_rms,
            sample_rate=sample_rate,
            total_samples=len(mono),
            active_samples=0,
            error="audio capture is silent (0 active samples)",
        )

    active_ms = round((len(active) / sample_rate) * 1000.0, 2)
    # Subtract local DC offset on the active segment as well.
    active_ac = _subtract_dc(active)
    overall_rms = math.sqrt(sum(s * s for s in active_ac) / len(active_ac))
    overall_rms_r = round(overall_rms, 4)

    # Duration guard: reject brief blips (e.g. 5ms click at expected_hz).
    required_ms = (
        max(MIN_ABSOLUTE_ACTIVE_MS, expected_duration_ms * MIN_ACTIVE_DURATION_FRACTION)
        if expected_duration_ms is not None
        else MIN_ABSOLUTE_ACTIVE_MS
    )
    if active_ms < required_ms:
        _, det_hz, pur = _analyze_window(active_ac, sample_rate, tolerance_hz=tolerance_hz)
        return AudioResult(
            passed=False,
            expected_hz=expected_hz,
            tolerance_hz=tolerance_hz,
            detected_hz=det_hz,
            rms=overall_rms_r,
            min_rms=min_rms,
            sample_rate=sample_rate,
            total_samples=len(mono),
            active_samples=len(active),
            active_ms=active_ms,
            spectral_purity=pur,
            error=(
                f"active audio duration {active_ms:.1f}ms is too short "
                f"(minimum {required_ms:.1f}ms)"
            ),
        )

    if overall_rms < min_rms:
        _, det_hz, pur = _analyze_window(active_ac, sample_rate, tolerance_hz=tolerance_hz)
        return AudioResult(
            passed=False,
            expected_hz=expected_hz,
            tolerance_hz=tolerance_hz,
            detected_hz=det_hz,
            rms=overall_rms_r,
            min_rms=min_rms,
            sample_rate=sample_rate,
            total_samples=len(mono),
            active_samples=len(active),
            active_ms=active_ms,
            spectral_purity=pur,
            error=f"audio RMS {overall_rms:.4f} below minimum {min_rms:.4f}",
        )

    # Partition active tone into >= 3 contiguous windows across start/middle/end so frequency
    # drift (e.g. 660->440->660) or mid-tone dropouts cannot hide behind a single center window.
    num_windows = max(3, min(6, int(active_ms // 75.0)))
    win_size = len(active_ac) // num_windows
    if win_size < 32:
        num_windows = max(1, len(active_ac) // 32)
        win_size = len(active_ac) // max(1, num_windows)

    win_freqs: list[float] = []
    win_rms_list: list[float] = []
    win_purities: list[float] = []
    window_errors: list[str] = []

    for idx in range(num_windows):
        start = idx * win_size
        end = len(active_ac) if idx == num_windows - 1 else (idx + 1) * win_size
        w_rms, w_hz, w_purity = _analyze_window(
            active_ac[start:end], sample_rate, tolerance_hz=tolerance_hz
        )
        win_rms_list.append(w_rms)
        win_freqs.append(w_hz)
        win_purities.append(w_purity)

        if w_rms < min_rms:
            window_errors.append(
                f"window {idx + 1}/{num_windows}: RMS {w_rms:.4f} below minimum {min_rms:.4f}"
            )
            continue
        diff_hz = abs(w_hz - expected_hz)
        if diff_hz > tolerance_hz:
            window_errors.append(
                f"window {idx + 1}/{num_windows}: audio frequency mismatch: "
                f"detected {w_hz:.2f} Hz, expected {expected_hz:.2f} +/- {tolerance_hz:.2f} Hz "
                f"(delta {diff_hz:.2f} Hz)"
            )
            continue
        if w_purity < min_purity:
            window_errors.append(
                f"window {idx + 1}/{num_windows}: spectral purity {w_purity:.3f} below "
                f"minimum {min_purity:.2f} (detected {w_hz:.2f} Hz)"
            )

    # Also check short 25ms sub-frames for choppy dropouts (e.g. 50% on/off gating).
    sub_len = max(16, int(sample_rate * 0.025))
    if len(active_ac) >= sub_len * 3:
        silent_subs = 0
        total_subs = len(active_ac) // sub_len
        for s_idx in range(total_subs):
            sub = _subtract_dc(active_ac[s_idx * sub_len : (s_idx + 1) * sub_len])
            sub_rms = math.sqrt(sum(v * v for v in sub) / len(sub))
            if sub_rms < min_rms * 0.5:
                silent_subs += 1
        if silent_subs > 0:
            window_errors.append(
                f"audio dropout detected: {silent_subs}/{total_subs} 25ms sub-frame(s) "
                f"below RMS {min_rms * 0.5:.4f}"
            )

    min_window_purity = round(min(win_purities), 4) if win_purities else 0.0
    # Report median window frequency (or worst offending window frequency on mismatch).
    sorted_freqs = sorted(win_freqs)
    median_hz = sorted_freqs[len(sorted_freqs) // 2] if sorted_freqs else 0.0
    worst_hz = (
        max(win_freqs, key=lambda f: abs(f - expected_hz)) if win_freqs else 0.0
    )
    reported_hz = worst_hz if abs(worst_hz - expected_hz) > tolerance_hz else median_hz

    if window_errors:
        return AudioResult(
            passed=False,
            expected_hz=expected_hz,
            tolerance_hz=tolerance_hz,
            detected_hz=reported_hz,
            rms=round(min(win_rms_list) if win_rms_list else overall_rms, 4),
            min_rms=min_rms,
            sample_rate=sample_rate,
            total_samples=len(mono),
            active_samples=len(active),
            active_ms=active_ms,
            spectral_purity=min_window_purity,
            windows_checked=num_windows,
            error=window_errors[0],
        )

    return AudioResult(
        passed=True,
        expected_hz=expected_hz,
        tolerance_hz=tolerance_hz,
        detected_hz=median_hz,
        rms=overall_rms_r,
        min_rms=min_rms,
        sample_rate=sample_rate,
        total_samples=len(mono),
        active_samples=len(active),
        active_ms=active_ms,
        spectral_purity=min_window_purity,
        windows_checked=num_windows,
    )


# ---------------------------------------------------------------------------
# Strict scene TOML discovery & validation (`crates/*/scenes/*.toml`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PixelAssertionSpec:
    name: str
    x: int
    y: int
    rgb: str


@dataclass(frozen=True)
class SceneSpec:
    name: str
    description: str
    crate_name: str
    toml_path: Path
    golden_path: Path | None
    width: int
    height: int
    render_mode: str
    bug_render_mode: str
    input_qcode: str | None
    expected_keycode: int | None
    tone_hz: int | None
    tone_ms: int | None
    bug_tone_hz: int | None
    expected_hz: float | None
    tolerance_hz: float
    min_rms: float
    pixels: tuple[PixelAssertionSpec, ...]
    binary: str = "kest-init"
    expected_serial: str | None = None


def _check_unknown_keys(
    toml_path: Path, section: str, table: dict[str, Any], allowed: frozenset[str]
) -> None:
    unknown = sorted(set(table.keys()) - allowed)
    if unknown:
        raise ValueError(
            f"{toml_path}: unknown key(s) in {section}: {', '.join(unknown)}"
        )


def _require_int(
    toml_path: Path, field_name: str, value: Any, *, min_val: int | None = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{toml_path}: {field_name} must be an integer, got {value!r}")
    if min_val is not None and value < min_val:
        raise ValueError(f"{toml_path}: {field_name} must be >= {min_val}, got {value}")
    return value


def _require_finite_float(
    toml_path: Path,
    field_name: str,
    value: Any,
    *,
    gt: float | None = None,
    lt: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{toml_path}: {field_name} must be a number, got {value!r}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{toml_path}: {field_name} must be finite, got {value!r}")
    if gt is not None and fval <= gt:
        raise ValueError(f"{toml_path}: {field_name} must be > {gt}, got {fval}")
    if lt is not None and fval >= lt:
        raise ValueError(f"{toml_path}: {field_name} must be < {lt}, got {fval}")
    return fval


def load_scene_spec(toml_path: Path) -> SceneSpec:
    raw = common.load_toml(toml_path)
    _check_unknown_keys(toml_path, "top-level", raw, _ALLOWED_TOP_SECTIONS)

    scene = raw.get("scene")
    if not isinstance(scene, dict):
        raise ValueError(f"{toml_path}: missing [scene] table")
    _check_unknown_keys(toml_path, "[scene]", scene, _ALLOWED_SCENE_KEYS)
    if not isinstance(scene.get("name"), str) or not scene["name"].strip():
        raise ValueError(f"{toml_path}: missing or empty [scene].name")
    name = scene["name"].strip()

    width = _require_int(toml_path, "[scene].width", scene.get("width", 640), min_val=1)
    height = _require_int(toml_path, "[scene].height", scene.get("height", 480), min_val=1)

    binary = "kest-init"
    if "binary" in scene:
        bin_raw = scene["binary"]
        if not isinstance(bin_raw, str) or bin_raw.strip() not in _ALLOWED_SCENE_BINARIES:
            raise ValueError(
                f"{toml_path}: [scene].binary must be one of {sorted(_ALLOWED_SCENE_BINARIES)}, "
                f"got {bin_raw!r}"
            )
        binary = bin_raw.strip()

    expected_serial: str | None = None
    if "expected_serial" in scene:
        es_raw = scene["expected_serial"]
        if not isinstance(es_raw, str) or not es_raw.strip():
            raise ValueError(f"{toml_path}: [scene].expected_serial must be a non-empty string")
        expected_serial = es_raw.strip()

    golden_path: Path | None = None
    if "golden" in scene:
        golden_raw = scene["golden"]
        if not isinstance(golden_raw, str) or not golden_raw.strip():
            raise ValueError(f"{toml_path}: [scene].golden must be a non-empty relative path")
        golden_rel = golden_raw.strip()
        if Path(golden_rel).is_absolute():
            raise ValueError(
                f"{toml_path}: [scene].golden must be a relative path inside {toml_path.parent}"
            )
        parent_resolved = toml_path.parent.resolve()
        candidate = (parent_resolved / golden_rel).resolve()
        if not candidate.is_relative_to(parent_resolved) or candidate == parent_resolved:
            raise ValueError(
                f"{toml_path}: [scene].golden escapes scene directory: {golden_rel!r}"
            )
        golden_path = candidate

    render_raw = raw.get("render")
    if render_raw is None:
        render: dict[str, Any] = {}
    elif isinstance(render_raw, dict):
        _check_unknown_keys(toml_path, "[render]", render_raw, _ALLOWED_RENDER_KEYS)
        render = render_raw
    else:
        raise ValueError(f"{toml_path}: [render] must be a table")
    render_mode = str(render.get("mode", "default")).strip()
    bug_render_mode = str(render.get("bug_mode", "bug_pixel")).strip()

    inp_raw = raw.get("input")
    if inp_raw is None:
        inp: dict[str, Any] = {}
    elif isinstance(inp_raw, dict):
        _check_unknown_keys(toml_path, "[input]", inp_raw, _ALLOWED_INPUT_KEYS)
        inp = inp_raw
    else:
        raise ValueError(f"{toml_path}: [input] must be a table")
    input_qcode: str | None = None
    if "qcode" in inp:
        if not isinstance(inp["qcode"], str) or not inp["qcode"].strip():
            raise ValueError(f"{toml_path}: [input].qcode must be a non-empty string")
        input_qcode = inp["qcode"].strip()
    expected_keycode = (
        _require_int(toml_path, "[input].expected_keycode", inp["expected_keycode"], min_val=0)
        if "expected_keycode" in inp
        else None
    )

    tone_hz: int | None = None
    tone_ms: int | None = None
    bug_tone_hz: int | None = None
    expected_hz: float | None = None
    tolerance_hz = 15.0
    min_rms = 0.05
    if "audio" in raw:
        audio = raw["audio"]
        if not isinstance(audio, dict):
            raise ValueError(f"{toml_path}: [audio] must be a table")
        _check_unknown_keys(toml_path, "[audio]", audio, _ALLOWED_AUDIO_KEYS)
        for req_key in ("tone_hz", "tone_ms", "expected_hz"):
            if req_key not in audio:
                raise ValueError(
                    f"{toml_path}: [audio] requires tone_hz, tone_ms, and expected_hz together "
                    f"(missing {req_key})"
                )
        tone_hz = _require_int(toml_path, "[audio].tone_hz", audio["tone_hz"], min_val=1)
        tone_ms = _require_int(toml_path, "[audio].tone_ms", audio["tone_ms"], min_val=1)
        expected_hz = _require_finite_float(
            toml_path, "[audio].expected_hz", audio["expected_hz"], gt=0.0
        )
        bug_tone_hz = (
            _require_int(toml_path, "[audio].bug_tone_hz", audio["bug_tone_hz"], min_val=1)
            if "bug_tone_hz" in audio
            else tone_hz + 220
        )
        tolerance_hz = _require_finite_float(
            toml_path, "[audio].tolerance_hz", audio.get("tolerance_hz", 15.0), gt=0.0
        )
        min_rms = _require_finite_float(
            toml_path, "[audio].min_rms", audio.get("min_rms", 0.05), gt=0.0, lt=1.0
        )

    pixels_raw = raw.get("pixels")
    if pixels_raw is None:
        pixels_list: list[Any] = []
    elif isinstance(pixels_raw, list):
        pixels_list = pixels_raw
    else:
        raise ValueError(f"{toml_path}: [[pixels]] must be an array of tables")

    pixels: list[PixelAssertionSpec] = []
    for idx, entry in enumerate(pixels_list):
        if not isinstance(entry, dict):
            raise ValueError(f"{toml_path}: pixels[{idx}] must be a table")
        _check_unknown_keys(toml_path, f"pixels[{idx}]", entry, _ALLOWED_PIXEL_KEYS)
        for req_key in ("x", "y", "rgb"):
            if req_key not in entry:
                raise ValueError(f"{toml_path}: pixels[{idx}] missing required key {req_key!r}")
        pname = str(entry.get("name", f"pixel_{idx}")).strip() or f"pixel_{idx}"
        px = _require_int(toml_path, f"pixels[{idx}].x", entry["x"], min_val=0)
        py = _require_int(toml_path, f"pixels[{idx}].y", entry["y"], min_val=0)
        if px >= width or py >= height:
            raise ValueError(
                f"{toml_path}: pixels[{idx}] ({px},{py}) out of bounds for {width}x{height}"
            )
        rgb_raw = entry["rgb"]
        if not isinstance(rgb_raw, str):
            raise ValueError(f"{toml_path}: pixels[{idx}].rgb must be a string")
        rgb = rgb_raw.strip()
        parse_hex_rgb(rgb)
        pixels.append(PixelAssertionSpec(name=pname, x=px, y=py, rgb=rgb))

    crate_name = toml_path.parent.parent.name
    return SceneSpec(
        name=name,
        description=str(scene.get("description", "")).strip(),
        crate_name=crate_name,
        toml_path=toml_path.resolve(),
        golden_path=golden_path,
        width=width,
        height=height,
        render_mode=render_mode,
        bug_render_mode=bug_render_mode,
        input_qcode=input_qcode,
        expected_keycode=expected_keycode,
        tone_hz=tone_hz,
        tone_ms=tone_ms,
        bug_tone_hz=bug_tone_hz,
        expected_hz=expected_hz,
        tolerance_hz=tolerance_hz,
        min_rms=min_rms,
        pixels=tuple(pixels),
        binary=binary,
        expected_serial=expected_serial,
    )


def discover_scenes(root: Path, scene_filter: str | None = None) -> list[SceneSpec]:
    """Discover all `crates/*/scenes/*.toml` scenes.

    When `scene_filter` is given, exact `spec.name == scene_filter` matches take
    precedence over substring matches so `--update boot_pattern` never updates
    `boot_pattern_2`.
    """
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return []
    all_scenes: list[SceneSpec] = []
    for toml_path in sorted(crates_dir.glob("*/scenes/*.toml")):
        if toml_path.is_file():
            all_scenes.append(load_scene_spec(toml_path))
    if scene_filter is None:
        return all_scenes
    exact = [s for s in all_scenes if s.name == scene_filter]
    if exact:
        return exact
    return [s for s in all_scenes if scene_filter in s.name]


# ---------------------------------------------------------------------------
# Live KVM scene runner (reuses `tier2` primitives)
# ---------------------------------------------------------------------------


@dataclass
class SceneRunResult:
    name: str
    crate: str
    passed: bool
    updated: bool
    elapsed_ms: float
    boot_ms: float
    same: SameResult | None = None
    pixels: list[PixelResult] = field(default_factory=list)
    audio: AudioResult | None = None
    diff_sheet: str | None = None
    golden_path: str | None = None
    error: str | None = None
    serial_text: str = ""
    stderr_text: str = ""
    qemu_cmd: list[str] = field(default_factory=list)


def pack_look_initrd(
    init_bin: Path,
    out_dir: Path,
    *,
    extra_bins: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Pack a content-addressed initrd for `./kest look` with fb0, dsp, ptmx, and evdev nodes."""
    if not init_bin.is_file():
        raise FileNotFoundError(f"kest-init binary not found: {init_bin}")
    t0 = time.perf_counter()
    init_bytes = init_bin.read_bytes()
    if not init_bytes:
        raise ValueError(f"kest-init binary is empty: {init_bin}")
    bin_hash = hashlib.sha256(init_bytes).hexdigest()[:12]
    release = f"kest-0.1.0-{bin_hash}"
    entry_list: list[tier2.CpioEntry] = [
        tier2.CpioEntry("init", init_bytes, 0o100755),
        tier2.CpioEntry("bin", b"", 0o040755),
        tier2.CpioEntry("dev", b"", 0o040755),
        tier2.CpioEntry("dev/console", b"", 0o020600, rdevmajor=5, rdevminor=1),
        tier2.CpioEntry("dev/ptmx", b"", 0o020666, rdevmajor=5, rdevminor=2),
        tier2.CpioEntry("dev/pts", b"", 0o040755),
        tier2.CpioEntry("dev/null", b"", 0o020666, rdevmajor=1, rdevminor=3),
        tier2.CpioEntry("dev/urandom", b"", 0o020666, rdevmajor=1, rdevminor=9),
        tier2.CpioEntry("dev/hwrng", b"", 0o020666, rdevmajor=10, rdevminor=183),
        tier2.CpioEntry("dev/dri", b"", 0o040755),
        tier2.CpioEntry("dev/dri/card0", b"", 0o020666, rdevmajor=226, rdevminor=0),
        tier2.CpioEntry("dev/fb0", b"", 0o020666, rdevmajor=29, rdevminor=0),
        tier2.CpioEntry("dev/dsp", b"", 0o020666, rdevmajor=14, rdevminor=3),
        tier2.CpioEntry("dev/input", b"", 0o040755),
        tier2.CpioEntry("dev/input/event0", b"", 0o020666, rdevmajor=13, rdevminor=64),
        tier2.CpioEntry("dev/input/event1", b"", 0o020666, rdevmajor=13, rdevminor=65),
        tier2.CpioEntry("dev/input/event2", b"", 0o020666, rdevmajor=13, rdevminor=66),
        tier2.CpioEntry("dev/input/event3", b"", 0o020666, rdevmajor=13, rdevminor=67),
        tier2.CpioEntry("etc", b"", 0o040755),
        tier2.CpioEntry("etc/kest-release", (release + "\n").encode("utf-8"), 0o100644),
    ]
    for name, path in sorted((extra_bins or {}).items()):
        if path.is_file():
            entry_list.append(tier2.CpioEntry(f"bin/{name}", path.read_bytes(), 0o100755))
    entries = tuple(entry_list)
    payload = tier2.build_newc_bytes(entries)
    initrd_sha = hashlib.sha256(payload).hexdigest()
    out_path = out_dir / f"look-initrd-{initrd_sha[:16]}.cpio"
    if not (out_path.is_file() and out_path.stat().st_size == len(payload)):
        _atomic_write_file(out_path, payload, mode=0o644)
    return {
        "path": str(out_path),
        "bytes": len(payload),
        "sha256": initrd_sha,
        "pack_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "release": release,
    }


def _send_qmp_key_tap(qmp: tier2.QmpClient, qcode: str) -> None:
    qmp.command(
        "input-send-event",
        {
            "events": [
                {
                    "type": "key",
                    "data": {
                        "down": True,
                        "key": {"type": "qcode", "data": qcode},
                    },
                },
                {
                    "type": "key",
                    "data": {
                        "down": False,
                        "key": {"type": "qcode", "data": qcode},
                    },
                },
            ],
        },
    )


def _capture_stable_screendump(
    qmp: tier2.QmpClient,
    ppm_path: Path,
    expected_w: int,
    expected_h: int,
    *,
    must_differ_from: RgbImage | None = None,
    timeout_s: float = 2.0,
) -> RgbImage:
    """Capture QMP screendump, waiting for DRM fbdev deferred flush to settle.

    Requires two consecutive identical non-all-black frames of the expected dimensions
    (and distinct from `must_differ_from` when supplied). Raises `TimeoutError` naming
    the exact unmet condition instead of returning an unverified frame.
    """
    deadline = time.perf_counter() + timeout_s
    last_img: RgbImage | None = None
    last_reason = "no screendump captured"
    while True:
        qmp.command("screendump", {"filename": str(ppm_path)})
        img = decode_ppm(ppm_path.read_bytes())
        non_black = any(b != 0 for b in img.data[: min(len(img.data), 65536)]) or any(
            b != 0 for b in img.data
        )
        changed = must_differ_from is None or img.data != must_differ_from.data

        if img.width != expected_w or img.height != expected_h:
            last_reason = (
                f"wrong dimensions ({img.width}x{img.height}, "
                f"expected {expected_w}x{expected_h})"
            )
        elif not non_black:
            last_reason = "all-black frame"
        elif not changed:
            last_reason = "frame unchanged after input"
        elif last_img is not None and last_img.data == img.data:
            return img
        else:
            last_reason = "frame did not stabilize across consecutive captures"

        last_img = img
        if time.perf_counter() >= deadline:
            raise TimeoutError(
                f"screendump timed out after {timeout_s:.1f}s: {last_reason}"
            )
        time.sleep(0.015)


def _evaluate_captured_scene(
    root: Path,
    spec: SceneSpec,
    actual_img: RgbImage,
    wav_bytes: bytes | None,
    *,
    update: bool,
    elapsed_ms: float,
    boot_ms: float,
    serial_text: str,
    stderr_text: str,
    qemu_cmd: list[str],
) -> SceneRunResult:
    """Evaluate pixels, audio, golden `same` / `--update`, and diff sheet with error isolation."""
    if actual_img.width != spec.width or actual_img.height != spec.height:
        raise RuntimeError(
            f"captured frame dimensions {actual_img.width}x{actual_img.height} "
            f"do not match scene {spec.width}x{spec.height}"
        )

    look_cache_dir = tier2.workspace_cache_root(root) / "look"
    diff_path = look_cache_dir / f"{spec.crate_name}--{spec.name}-diff.png"
    diff_written: str | None = None
    errors: list[str] = []

    # 1. Evaluate ALL pixel assertions first.
    pixel_results = [
        assert_pixel(actual_img, name=p.name, x=p.x, y=p.y, expected_hex=p.rgb)
        for p in spec.pixels
    ]
    for pr in pixel_results:
        if not pr.passed and pr.error:
            errors.append(pr.error)

    # 1b. Evaluate optional expected serial marker (e.g. zero-restart theme transition).
    if spec.expected_serial is not None and spec.expected_serial not in serial_text:
        errors.append(
            f"missing expected serial marker {spec.expected_serial!r}"
        )

    # 2. Evaluate `hear` audio assertions BEFORE deciding whether `--update` may write golden.
    audio_result: AudioResult | None = None
    if spec.expected_hz is not None:
        if wav_bytes is None:
            audio_result = AudioResult(
                passed=False,
                expected_hz=spec.expected_hz,
                tolerance_hz=spec.tolerance_hz,
                detected_hz=0.0,
                rms=0.0,
                min_rms=spec.min_rms,
                sample_rate=0,
                total_samples=0,
                active_samples=0,
                error="QEMU produced no WAV audio capture",
            )
            errors.append(audio_result.error or "missing WAV capture")
        else:
            with tempfile.NamedTemporaryFile(prefix="kest-wav-", suffix=".wav", delete=True) as tf:
                tf.write(wav_bytes)
                tf.flush()
                audio_result = analyze_wav(
                    Path(tf.name),
                    expected_hz=spec.expected_hz,
                    tolerance_hz=spec.tolerance_hz,
                    min_rms=spec.min_rms,
                    expected_duration_ms=float(spec.tone_ms) if spec.tone_ms is not None else None,
                )
            if not audio_result.passed and audio_result.error:
                errors.append(audio_result.error)

    blank_img = RgbImage(
        actual_img.width,
        actual_img.height,
        bytes(actual_img.width * actual_img.height * 3),
    )

    # 3. Golden `same` assertion or gated `--update`.
    same_result: SameResult | None = None
    updated = False
    if update:
        if spec.golden_path is None:
            errors.append("cannot --update scene without [scene].golden")
        elif errors:
            # Never overwrite golden PNG when pixel or audio assertions fail.
            prev_img = blank_img
            if spec.golden_path.is_file():
                try:
                    prev_img = decode_png(spec.golden_path.read_bytes())
                except Exception:
                    prev_img = blank_img
            sheet = build_diff_contact_sheet(prev_img, actual_img)
            _atomic_write_file(diff_path, encode_png(sheet), mode=0o644)
            diff_written = str(diff_path)
            errors.append("refused to overwrite golden PNG because pixel or audio assertions failed")
        else:
            prev_golden: RgbImage = actual_img
            if spec.golden_path.is_file():
                try:
                    prev_golden = decode_png(spec.golden_path.read_bytes())
                except Exception:
                    # Corrupt existing golden: fall back to blank panel so `--update` repairs it.
                    prev_golden = blank_img
            sheet = build_diff_contact_sheet(prev_golden, actual_img)
            _atomic_write_file(diff_path, encode_png(sheet), mode=0o644)
            diff_written = str(diff_path)
            _atomic_write_file(spec.golden_path, encode_png(actual_img), mode=0o644)
            same_result = SameResult(
                passed=True,
                mismatched_pixels=0,
                total_pixels=actual_img.width * actual_img.height,
                max_channel_delta=0,
            )
            updated = True
    elif spec.golden_path is not None:
        if not spec.golden_path.is_file():
            err = f"missing golden PNG baseline: {spec.golden_path} (run `./kest look --update`)"
            same_result = SameResult(
                passed=False,
                mismatched_pixels=actual_img.width * actual_img.height,
                total_pixels=actual_img.width * actual_img.height,
                max_channel_delta=255,
                error=err,
            )
            errors.append(err)
            sheet = build_diff_contact_sheet(blank_img, actual_img)
            _atomic_write_file(diff_path, encode_png(sheet), mode=0o644)
            diff_written = str(diff_path)
        else:
            expected_img = decode_png(spec.golden_path.read_bytes())
            same_result = assert_same(expected_img, actual_img)
            if not same_result.passed:
                if same_result.error:
                    errors.append(same_result.error)
                sheet = build_diff_contact_sheet(expected_img, actual_img)
                _atomic_write_file(diff_path, encode_png(sheet), mode=0o644)
                diff_written = str(diff_path)
            elif any(not pr.passed for pr in pixel_results):
                sheet = build_diff_contact_sheet(expected_img, actual_img)
                _atomic_write_file(diff_path, encode_png(sheet), mode=0o644)
                diff_written = str(diff_path)
    elif any(not pr.passed for pr in pixel_results):
        sheet = build_diff_contact_sheet(blank_img, actual_img)
        _atomic_write_file(diff_path, encode_png(sheet), mode=0o644)
        diff_written = str(diff_path)

    passed = not errors
    if passed and not update:
        diff_path.unlink(missing_ok=True)

    return SceneRunResult(
        name=spec.name,
        crate=spec.crate_name,
        passed=passed,
        updated=updated,
        elapsed_ms=elapsed_ms,
        boot_ms=boot_ms,
        same=same_result,
        pixels=pixel_results,
        audio=audio_result,
        diff_sheet=diff_written,
        golden_path=str(spec.golden_path) if spec.golden_path is not None else None,
        error="; ".join(errors) if errors else None,
        serial_text=serial_text,
        stderr_text=stderr_text,
        qemu_cmd=qemu_cmd,
    )


def run_scene_kvm(
    root: Path,
    spec: SceneSpec,
    *,
    kernel_info: dict[str, Any],
    initrd_info: dict[str, Any],
    slot_pool: tier2.MemorySlotPool,
    update: bool = False,
    plant_pixel_bug: bool = False,
    plant_audio_bug: bool = False,
) -> SceneRunResult:
    """Boot KVM with `virtio-gpu-pci`, `virtio-keyboard-pci`, `virtio-sound-pci` and run scene."""
    t0 = time.perf_counter()
    vmlinuz = Path(kernel_info["vmlinuz"])
    initrd = Path(initrd_info["path"])
    vm_cfg = tier2._vm_config(mem_mb=LOOK_VM_MEM_MB)
    vm_cfg["append"] = f"{vm_cfg['append']} vt.global_cursor_default=0"
    base_cmd = tier2._base_qemu_cmd(vmlinuz, initrd, vm_cfg)

    render_mode = spec.bug_render_mode if plant_pixel_bug else spec.render_mode
    tone_hz = (
        spec.bug_tone_hz
        if (plant_audio_bug and spec.bug_tone_hz is not None)
        else spec.tone_hz
    )

    state: dict[str, Any] = {"proc": None, "serial": None, "cmd": base_cmd}
    boot_ms = 0.0
    actual_img: RgbImage | None = None
    wav_bytes: bytes | None = None
    serial_text = ""
    stderr_text = ""
    qemu_cmd = list(base_cmd)

    # Keep try/except INSIDE ExitStack so QEMU termination, stderr capture, and serial
    # draining happen BEFORE ExitStack closes sockets/pipes (preserving panic Call Traces!).
    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(slot_pool.acquire())
            scratch = Path(
                stack.enter_context(tempfile.TemporaryDirectory(prefix="kest-look-", dir="/tmp"))
            )
            ppm_path = scratch / "frame.ppm"
            wav_path = scratch / "audio.wav"
            extra_args = (
                "-device",
                f"virtio-gpu-pci,xres={spec.width},yres={spec.height}",
                "-device",
                "virtio-keyboard-pci,id=kbd0",
                "-audiodev",
                f"wav,id=snd0,path={wav_path}",
                "-device",
                "virtio-sound-pci,audiodev=snd0",
            )
            proc, serial, qmp, cmd, t_boot = tier2._launch_qemu_session(
                stack,
                base_cmd,
                extra_args=extra_args,
                prefix="kest-look-vm-",
                timeout_s=15.0,
                state=state,
            )
            qemu_cmd = cmd
            serial.wait_for_marker(b"KEST_INIT_READY", timeout_s=10.0, proc=proc)
            boot_ms = round((time.perf_counter() - t_boot) * 1000.0, 2)

            def send_expect(command: str, expected_prefix: str, timeout_s: float = 5.0) -> str:
                start_idx = serial.line_count()
                serial.send_line(command)
                _, line = serial.wait_for_line(
                    lambda ln: ln.startswith(expected_prefix) or ln.startswith("ERR "),
                    start_index=start_idx,
                    timeout_s=timeout_s,
                    proc=proc,
                )
                if line.startswith("ERR "):
                    raise RuntimeError(f"guest rejected {command!r}: {line}")
                return line

            # 1. Render initial deterministic pattern to /dev/fb0
            reply = send_expect(f"SCENE_RENDER {render_mode}", "SCENE_OK ")
            if reply != f"SCENE_OK {render_mode}":
                raise RuntimeError(f"unexpected SCENE_RENDER reply: {reply!r}")

            pre_input_img: RgbImage | None = None
            # 2. If scene specifies keyboard input, capture pre-input frame, arm evdev -> QMP key -> WAIT_KEY
            if spec.input_qcode is not None:
                pre_input_img = _capture_stable_screendump(
                    qmp, ppm_path, spec.width, spec.height
                )
                send_expect("ARM_INPUT", "INPUT_OK ")
                _send_qmp_key_tap(qmp, spec.input_qcode)
                key_reply = send_expect("WAIT_KEY", "KEY_OK ", timeout_s=5.0)
                if spec.expected_keycode is not None:
                    want = f"KEY_OK {spec.expected_keycode}"
                    if key_reply != want:
                        raise RuntimeError(
                            f"evdev keycode mismatch: expected {want!r}, got {key_reply!r}"
                        )

            # 3. Capture post-input framebuffer via QMP screendump (guaranteeing fbdev flush updated)
            actual_img = _capture_stable_screendump(
                qmp,
                ppm_path,
                spec.width,
                spec.height,
                must_differ_from=pre_input_img,
            )

            # 4. Play audio tone via /dev/dsp -> virtio-sound-pci -> QEMU WAV audiodev
            if tone_hz is not None and spec.tone_ms is not None:
                tone_reply = send_expect(
                    f"PLAY_TONE {tone_hz} {spec.tone_ms}",
                    "TONE_OK ",
                    timeout_s=max(5.0, spec.tone_ms / 1000.0 + 3.0),
                )
                want_tone = f"TONE_OK {tone_hz} {spec.tone_ms}"
                if tone_reply != want_tone:
                    raise RuntimeError(f"unexpected PLAY_TONE reply: {tone_reply!r}")

            # 5. Clean QEMU shutdown (flushes WAV) + strict kernel health check
            serial.drain_buffered()
            if serial.eof_seen or proc.poll() is not None:
                raise tier2.KernelCrashError(
                    "unexpected serial EOF / premature VM exit before shutdown",
                    matched_patterns=[],
                    serial_text=serial.transcript(),
                    qemu_cmd=cmd,
                )
            qmp.command("quit")
            rc = proc.wait(timeout=5.0)
            serial.drain_to_eof(timeout_s=2.0, raise_on_timeout=True)
            stderr_text = tier2._terminate_qemu_process(proc)
            serial_text = serial.transcript()

            if matched := tier2.detect_kernel_failures(serial_text):
                raise tier2.KernelCrashError(
                    f"kernel failure detected: {', '.join(matched)}",
                    matched_patterns=matched,
                    serial_text=serial_text,
                    qemu_cmd=cmd,
                    stderr_text=stderr_text,
                )
            if rc != 0:
                raise tier2.KernelCrashError(
                    f"QEMU exited with non-zero status {rc}",
                    matched_patterns=[],
                    serial_text=serial_text,
                    qemu_cmd=cmd,
                    stderr_text=stderr_text,
                )
            if wav_path.is_file():
                wav_bytes = wav_path.read_bytes()
        except BaseException as exc:
            serial_obj: tier2.SerialConsole | None = state["serial"]
            if serial_obj is not None and isinstance(exc, tier2.KernelCrashError):
                serial_obj.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
            stderr_extra = tier2._terminate_qemu_process(state["proc"])
            stderr_text = stderr_text or stderr_extra
            if serial_obj is not None:
                serial_obj.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
            prev_serial = exc.serial_text if isinstance(exc, tier2.KernelCrashError) else ""
            serial_text = tier2._merge_transcript(
                prev_serial, serial_obj.transcript() if serial_obj else ""
            )
            if not isinstance(exc, Exception):
                raise
            return SceneRunResult(
                name=spec.name,
                crate=spec.crate_name,
                passed=False,
                updated=False,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                boot_ms=boot_ms,
                error=str(exc),
                serial_text=serial_text,
                stderr_text=stderr_text,
                qemu_cmd=state["cmd"],
            )

    assert actual_img is not None
    try:
        return _evaluate_captured_scene(
            root,
            spec,
            actual_img,
            wav_bytes,
            update=update,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            boot_ms=boot_ms,
            serial_text=serial_text,
            stderr_text=stderr_text,
            qemu_cmd=qemu_cmd,
        )
    except Exception as exc:
        return SceneRunResult(
            name=spec.name,
            crate=spec.crate_name,
            passed=False,
            updated=False,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            boot_ms=boot_ms,
            golden_path=str(spec.golden_path) if spec.golden_path is not None else None,
            error=str(exc),
            serial_text=serial_text,
            stderr_text=stderr_text,
            qemu_cmd=qemu_cmd,
        )


# ---------------------------------------------------------------------------
# CLI entry point (`cmd_look` & `add_subparser`)
# ---------------------------------------------------------------------------


def _validate_plant_flags(
    specs: list[SceneSpec], *, plant_pixel_bug: bool, plant_audio_bug: bool
) -> str | None:
    if plant_pixel_bug:
        missing = [s.name for s in specs if s.golden_path is None and not s.pixels]
        if missing:
            return (
                "--plant-pixel-bug requires visual assertions (`golden` or `[[pixels]]`), "
                f"none defined in scene(s): {', '.join(missing)}"
            )
    if plant_audio_bug:
        missing = [s.name for s in specs if s.expected_hz is None]
        if missing:
            return (
                "--plant-audio-bug requires an `[audio]` section, "
                f"absent in scene(s): {', '.join(missing)}"
            )
    return None


def cmd_look(
    root: Path,
    *,
    scene: str | None = None,
    update: bool = False,
    as_json: bool = False,
    plant_pixel_bug: bool = False,
    plant_audio_bug: bool = False,
) -> int:
    """Run visual & audio verification scenes under KVM (`./kest look`)."""
    t_total = time.perf_counter()
    root = root.resolve()
    crash_log = tier2.workspace_cache_root(root) / "crash.log"
    crash_log.unlink(missing_ok=True)

    if update and (plant_pixel_bug or plant_audio_bug):
        msg = "--update cannot be combined with --plant-pixel-bug or --plant-audio-bug"
        if as_json:
            print(json.dumps({"passed": False, "error": msg}, indent=2))
        else:
            print(f"kest look: FAIL ({msg})", file=sys.stderr)
        return 1

    try:
        specs = discover_scenes(root, scene_filter=scene)
    except Exception as exc:
        msg = f"scene discovery failed: {exc}"
        if as_json:
            print(json.dumps({"passed": False, "error": msg, "executed": 0}, indent=2))
        else:
            print(f"kest look: FAIL ({msg})", file=sys.stderr)
        return 1

    if not specs:
        msg = (
            f"0 visual/audio scenes matched filter {scene!r} under crates/*/scenes/*.toml"
            if scene
            else "0 visual/audio scenes found under crates/*/scenes/*.toml"
        )
        if as_json:
            print(json.dumps({"passed": False, "error": msg, "executed": 0}, indent=2))
        else:
            print(f"kest look: FAIL ({msg})", file=sys.stderr)
        return 1

    if plant_err := _validate_plant_flags(
        specs, plant_pixel_bug=plant_pixel_bug, plant_audio_bug=plant_audio_bug
    ):
        if as_json:
            print(json.dumps({"passed": False, "error": plant_err, "executed": 0}, indent=2))
        else:
            print(f"kest look: FAIL ({plant_err})", file=sys.stderr)
        return 1

    if not shutil.which("qemu-system-x86_64"):
        msg = "qemu-system-x86_64 not found in PATH"
        if as_json:
            print(json.dumps({"passed": False, "error": msg}, indent=2))
        else:
            print(f"kest look: FAIL ({msg})", file=sys.stderr)
        return 1
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        msg = "/dev/kvm is not accessible; KVM is required for `./kest look`"
        if as_json:
            print(json.dumps({"passed": False, "error": msg}, indent=2))
        else:
            print(f"kest look: FAIL ({msg})", file=sys.stderr)
        return 1

    try:
        kernel_info = tier2.query_kernel_info(root)
        sysmap_path = Path(kernel_info["system_map"])
        sym_map = tier2.KernelSymbolMap.from_file(sysmap_path) if sysmap_path.is_file() else None
        initrd_cache_dir = tier2.workspace_cache_root(root) / "initrds"
        initrd_by_bin: dict[str, dict[str, Any]] = {}
        init_build_ms = 0.0
        for bin_name in sorted({s.binary for s in specs}):
            if bin_name == "kest-init":
                bin_path, build_ms = tier2.build_kest_init(root)
            elif bin_name == "kest-desktop":
                bin_path, build_ms = tier2.build_kest_desktop(root)
            else:
                raise ValueError(f"unsupported scene binary: {bin_name!r}")
            init_build_ms = round(init_build_ms + build_ms, 2)
            initrd_by_bin[bin_name] = pack_look_initrd(bin_path, initrd_cache_dir)

        slot_pool = tier2.MemorySlotPool(
            max_slots=tier2.compute_slot_count(vm_mem_mb=LOOK_VM_MEM_MB)
        )

        results: list[SceneRunResult] = []
        for spec in specs:
            results.append(
                run_scene_kvm(
                    root,
                    spec,
                    kernel_info=kernel_info,
                    initrd_info=initrd_by_bin[spec.binary],
                    slot_pool=slot_pool,
                    update=update,
                    plant_pixel_bug=plant_pixel_bug,
                    plant_audio_bug=plant_audio_bug,
                )
            )
    except Exception as exc:
        total_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
        if as_json:
            print(json.dumps({"passed": False, "error": str(exc), "total_ms": total_ms}, indent=2))
        else:
            print(f"kest look: FAIL ({exc})", file=sys.stderr)
        return 1

    failures = [r for r in results if not r.passed]
    written_crash: Path | None = None
    if failures:
        fail_records = [
            tier2.KvmTestResult(
                name=f"look:{r.crate}/{r.name}",
                passed=False,
                elapsed_ms=r.elapsed_ms,
                restore_ms=r.boot_ms,
                detail="FAILED",
                error=r.error,
                serial_text=r.serial_text,
                stderr_text=r.stderr_text,
                qemu_cmd=r.qemu_cmd,
                matched_patterns=tier2.detect_kernel_failures(r.serial_text),
            )
            for r in failures
        ]
        fallback_cmd = failures[0].qemu_cmd if failures[0].qemu_cmd else []
        written_crash, _ = tier2.write_failures_crash_log(
            root, fail_records, fallback_cmd=fallback_cmd, sym_map=sym_map
        )

    total_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
    desktop_scenes_passed = len(
        {
            r.name
            for r in results
            if r.passed and r.crate == "kest-desktop" and r.name in REQUIRED_DESKTOP_SCENES
        }
    )
    summary = {
        "passed": not failures,
        "executed": len(results),
        "failed": len(failures),
        "desktop_scenes_passed": desktop_scenes_passed,
        "updated": update,
        "plant_pixel_bug": plant_pixel_bug,
        "plant_audio_bug": plant_audio_bug,
        "total_ms": total_ms,
        "init_build_ms": init_build_ms,
        "crash_log": str(written_crash) if written_crash else None,
        "kernel": {
            "version": kernel_info["version"],
            "hash": kernel_info["hash"],
            "cache_hit": kernel_info["cache_hit"],
        },
        "scenes": [
            {
                "name": r.name,
                "crate": r.crate,
                "passed": r.passed,
                "updated": r.updated,
                "elapsed_ms": r.elapsed_ms,
                "boot_ms": r.boot_ms,
                "golden_path": r.golden_path,
                "diff_sheet": r.diff_sheet,
                "same": None
                if r.same is None
                else {
                    "passed": r.same.passed,
                    "mismatched_pixels": r.same.mismatched_pixels,
                    "total_pixels": r.same.total_pixels,
                    "max_channel_delta": r.same.max_channel_delta,
                    "first_mismatch": r.same.first_mismatch,
                    "error": r.same.error,
                },
                "pixels": [
                    {
                        "name": p.name,
                        "x": p.x,
                        "y": p.y,
                        "expected": p.expected,
                        "actual": p.actual,
                        "passed": p.passed,
                        "error": p.error,
                    }
                    for p in r.pixels
                ],
                "audio": None
                if r.audio is None
                else {
                    "passed": r.audio.passed,
                    "expected_hz": r.audio.expected_hz,
                    "tolerance_hz": r.audio.tolerance_hz,
                    "detected_hz": r.audio.detected_hz,
                    "rms": r.audio.rms,
                    "min_rms": r.audio.min_rms,
                    "sample_rate": r.audio.sample_rate,
                    "active_samples": r.audio.active_samples,
                    "active_ms": r.audio.active_ms,
                    "spectral_purity": r.audio.spectral_purity,
                    "windows_checked": r.audio.windows_checked,
                    "error": r.audio.error,
                },
                "error": r.error,
            }
            for r in results
        ],
    }

    if as_json:
        print(json.dumps(summary, indent=2))
    else:
        for r in results:
            tag = "PASS" if r.passed else "FAIL"
            px_pass = sum(1 for p in r.pixels if p.passed)
            audio_note = (
                f", hear={r.audio.detected_hz:.1f}Hz "
                f"(rms={r.audio.rms:.3f}, purity={r.audio.spectral_purity:.2f})"
                if r.audio is not None
                else ""
            )
            upd_note = " [updated golden]" if r.updated else ""
            print(
                f"[{tag}] {r.name:<18} pixels={px_pass}/{len(r.pixels)}{audio_note}"
                f"{upd_note} (boot {r.boot_ms:.0f}ms, total {r.elapsed_ms:.0f}ms)"
            )
            if r.diff_sheet:
                print(f"       diff sheet: {r.diff_sheet}")
            if r.error:
                print(f"       error: {r.error}")
        if not failures:
            print(f"kest look: PASS ({len(results)} scene(s), {total_ms:.0f}ms)")
        else:
            crash_note = f"; crash log: {written_crash}" if written_crash else ""
            print(
                f"kest look: FAIL ({len(failures)}/{len(results)} scene(s) failed"
                f"{crash_note}, {total_ms:.0f}ms)"
            )

    return 0 if not failures else 1


def _configure_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument(
        "scene",
        nargs="?",
        default=None,
        help="Optional scene name filter (discovers crates/*/scenes/*.toml).",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Update golden PNG baseline(s) and write side-by-side contact sheet(s).",
    )
    parser.add_argument(
        "--plant-pixel-bug",
        action="store_true",
        help="Render planted pixel-bug variant to verify `same`/`pixel` fail and emit diff sheet.",
    )
    parser.add_argument(
        "--plant-audio-bug",
        action="store_true",
        help="Play shifted tone frequency to verify `hear` fails cleanly.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Workspace root directory (defaults to repo root).",
    )
    return parser


def add_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the `look` subcommand on an argparse subparsers object."""
    p = subparsers.add_parser(
        "look",
        help="Tier 2 visual & audio scene verification under KVM.",
    )
    return _configure_parser(p)


def main(argv: list[str] | None = None) -> int:
    parser = _configure_parser(
        argparse.ArgumentParser(
            prog="look.py",
            description="Kest Tier 2 visual & audio scene verification harness.",
        )
    )
    args = parser.parse_args(argv)
    return cmd_look(
        args.root.resolve(),
        scene=args.scene,
        update=args.update,
        as_json=args.as_json,
        plant_pixel_bug=args.plant_pixel_bug,
        plant_audio_bug=args.plant_audio_bug,
    )


if __name__ == "__main__":
    raise SystemExit(main())

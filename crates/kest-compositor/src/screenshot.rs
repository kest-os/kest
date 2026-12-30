//! Lossless RGB24 region screenshot capture and pure-Rust standard PNG encoder/decoder.

use kest_gfx::{Framebuffer, Rect};
use kest_proto::{Error, Result, crc32};

use crate::layout::WindowId;
use crate::output::OutputId;

pub const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const MAX_STORED_BLOCK: usize = 65_535;
const ADLER32_MOD: u32 = 65_521;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenshotRegion {
    Full,
    Output(OutputId),
    Window(WindowId),
    Rect(Rect),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedImage {
    pub width: u32,
    pub height: u32,
    pub rgb24: Vec<u8>,
}

impl CapturedImage {
    pub fn to_png(&self) -> Result<Vec<u8>> {
        encode_png_rgb24(self.width, self.height, &self.rgb24)
    }

    pub fn get_pixel(&self, x: u32, y: u32) -> Option<(u8, u8, u8)> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let off = ((y as usize) * (self.width as usize) + (x as usize)) * 3;
        Some((self.rgb24[off], self.rgb24[off + 1], self.rgb24[off + 2]))
    }
}

pub fn capture_framebuffer_region(fb: &Framebuffer, region: Rect) -> Result<CapturedImage> {
    let clipped = region.intersect(fb.bounds()).ok_or(Error::InvalidInput)?;
    let (w, h) = (clipped.width as usize, clipped.height as usize);
    let cap = w
        .checked_mul(h)
        .and_then(|n| n.checked_mul(3))
        .ok_or(Error::InvalidInput)?;
    let mut rgb24 = Vec::with_capacity(cap);
    let (src, stride, x0, y0) = (
        fb.as_bytes(),
        fb.stride() as usize,
        clipped.x as usize,
        clipped.y as usize,
    );
    for row in 0..h {
        let start = (y0 + row) * stride + x0 * 4;
        for px in src[start..start + w * 4].as_chunks::<4>().0 {
            rgb24.extend_from_slice(&[px[2], px[1], px[0]]);
        }
    }
    Ok(CapturedImage {
        width: clipped.width,
        height: clipped.height,
        rgb24,
    })
}

pub fn adler32(data: &[u8]) -> u32 {
    let (mut s1, mut s2) = (1u32, 0u32);
    for &b in data {
        s1 = (s1 + u32::from(b)) % ADLER32_MOD;
        s2 = (s2 + s1) % ADLER32_MOD;
    }
    (s2 << 16) | s1
}

pub fn encode_png_rgb24(width: u32, height: u32, rgb24: &[u8]) -> Result<Vec<u8>> {
    if width == 0 || height == 0 {
        return Err(Error::InvalidInput);
    }
    let row_bytes = (width as usize).checked_mul(3).ok_or(Error::InvalidInput)?;
    let expected = row_bytes
        .checked_mul(height as usize)
        .ok_or(Error::InvalidInput)?;
    if rgb24.len() != expected {
        return Err(Error::InvalidInput);
    }
    let raw_len = (row_bytes + 1)
        .checked_mul(height as usize)
        .ok_or(Error::InvalidInput)?;
    let mut raw = Vec::with_capacity(raw_len);
    for row in rgb24.chunks_exact(row_bytes) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let blocks = raw.len().div_ceil(MAX_STORED_BLOCK).max(1);
    let mut zlib = Vec::with_capacity(6 + raw.len() + blocks * 5);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut off = 0usize;
    while off < raw.len() {
        let len = (raw.len() - off).min(MAX_STORED_BLOCK);
        let len16 = len as u16;
        zlib.push(u8::from(off + len == raw.len()));
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[off..off + len]);
        off += len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(57 + zlib.len());
    out.extend_from_slice(&PNG_SIGNATURE);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    (ihdr[8], ihdr[9]) = (8, 2);
    write_chunk(&mut out, *b"IHDR", &ihdr)?;
    write_chunk(&mut out, *b"IDAT", &zlib)?;
    write_chunk(&mut out, *b"IEND", &[])?;
    Ok(out)
}

fn write_chunk(out: &mut Vec<u8>, tag: [u8; 4], data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| Error::InvalidInput)?;
    out.extend_from_slice(&len.to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(&tag);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&out[crc_start..]).to_be_bytes());
    Ok(())
}

fn read_be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

pub fn decode_png_rgb24(png: &[u8]) -> Result<CapturedImage> {
    if png.len() < 8 || png[..8] != PNG_SIGNATURE {
        return Err(Error::CorruptFrame);
    }
    let (mut pos, mut width, mut height, mut ihdr, mut iend) = (8usize, 0u32, 0u32, false, false);
    let mut idat = Vec::new();
    while pos < png.len() {
        if pos + 12 > png.len() {
            return Err(Error::CorruptFrame);
        }
        let len = read_be_u32(&png[pos..pos + 4]) as usize;
        let data_end = (pos + 8).checked_add(len).ok_or(Error::CorruptFrame)?;
        let crc_end = data_end.checked_add(4).ok_or(Error::CorruptFrame)?;
        if crc_end > png.len()
            || read_be_u32(&png[data_end..crc_end]) != crc32(&png[pos + 4..data_end])
        {
            return Err(Error::CorruptFrame);
        }
        let data = &png[pos + 8..data_end];
        match &png[pos + 4..pos + 8] {
            b"IHDR" if !ihdr && data.len() == 13 && data[8..] == [8, 2, 0, 0, 0] => {
                (width, height, ihdr) = (read_be_u32(&data[0..4]), read_be_u32(&data[4..8]), true);
                if width == 0 || height == 0 {
                    return Err(Error::CorruptFrame);
                }
            }
            b"IDAT" if ihdr && !iend => idat.extend_from_slice(data),
            b"IEND" if ihdr && data.is_empty() => {
                (iend, pos) = (true, crc_end);
                break;
            }
            b"IHDR" | b"IDAT" | b"IEND" => return Err(Error::CorruptFrame),
            _ if !ihdr => return Err(Error::CorruptFrame),
            _ => {}
        }
        pos = crc_end;
    }
    if !ihdr || !iend || pos != png.len() || idat.len() < 6 {
        return Err(Error::CorruptFrame);
    }
    let (cmf, flg) = (idat[0], idat[1]);
    if (cmf & 0x0F) != 8 || ((u16::from(cmf) * 256 + u16::from(flg)) % 31) != 0 || (flg & 0x20) != 0
    {
        return Err(Error::CorruptFrame);
    }
    let payload_end = idat.len() - 4;
    let (mut raw, mut zpos, mut done) = (Vec::new(), 2usize, false);
    while !done {
        if zpos + 5 > payload_end || (idat[zpos] >> 1) != 0 {
            return Err(Error::CorruptFrame);
        }
        let len = u16::from_le_bytes([idat[zpos + 1], idat[zpos + 2]]);
        let nlen = u16::from_le_bytes([idat[zpos + 3], idat[zpos + 4]]);
        let end = zpos + 5 + usize::from(len);
        if len != !nlen || end > payload_end {
            return Err(Error::CorruptFrame);
        }
        raw.extend_from_slice(&idat[zpos + 5..end]);
        (done, zpos) = ((idat[zpos] & 1) != 0, end);
    }
    if zpos != payload_end || adler32(&raw) != read_be_u32(&idat[payload_end..]) {
        return Err(Error::CorruptFrame);
    }
    let rb = (width as usize).checked_mul(3).ok_or(Error::CorruptFrame)?;
    let sl = rb.checked_add(1).ok_or(Error::CorruptFrame)?;
    if raw.len() != sl.checked_mul(height as usize).ok_or(Error::CorruptFrame)? {
        return Err(Error::CorruptFrame);
    }
    let mut rgb24 = Vec::with_capacity(rb * (height as usize));
    for line in raw.chunks_exact(sl) {
        if line[0] != 0 {
            return Err(Error::CorruptFrame);
        }
        rgb24.extend_from_slice(&line[1..]);
    }
    Ok(CapturedImage {
        width,
        height,
        rgb24,
    })
}

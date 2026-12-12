//! Minimal zero-dependency RFC 1951/1952 gzip codec (LZ77 + Fixed Huffman).
//! Used both at build time (`build.rs`) to pre-compress embedded Web UI assets
//! and at runtime to compress dynamic HTTP responses or inflate embedded assets.

const WINDOW_SIZE: usize = 32_768;
const SMALL_WINDOW_SIZE: usize = 4_096;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const HASH_BITS: usize = 14;
const HASH_SIZE: usize = 1 << HASH_BITS;
const SMALL_HASH_BITS: usize = 11;
const SMALL_HASH_SIZE: usize = 1 << SMALL_HASH_BITS;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        let idx = ((crc ^ byte as u32) & 0xff) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    bits: u32,
}

impl BitWriter {
    fn new(capacity: usize) -> Self {
        Self {
            out: Vec::with_capacity(capacity),
            acc: 0,
            bits: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, value: u32, count: u32) {
        self.acc |= (value as u64) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }

    #[inline]
    fn write_huffman(&mut self, code: u16, len: u32) {
        let rev = (code.reverse_bits() >> (16 - len)) as u32;
        self.write_bits(rev, len);
    }

    #[inline]
    fn write_lit_len(&mut self, sym: u16) {
        if sym <= 143 {
            self.write_huffman(0x0030 + sym, 8);
        } else if sym <= 255 {
            self.write_huffman(0x0190 + (sym - 144), 9);
        } else if sym <= 279 {
            self.write_huffman(sym - 256, 7);
        } else {
            self.write_huffman(0x00c0 + (sym - 280), 8);
        }
    }

    #[inline]
    fn write_match(&mut self, len: usize, dist: usize) {
        let len_u16 = len as u16;
        let len_idx = match LENGTH_BASE.binary_search(&len_u16) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        self.write_lit_len(257 + len_idx as u16);
        let extra = LENGTH_EXTRA[len_idx] as u32;
        if extra > 0 {
            self.write_bits((len_u16 - LENGTH_BASE[len_idx]) as u32, extra);
        }

        let dist_u16 = dist as u16;
        let dist_idx = match DIST_BASE.binary_search(&dist_u16) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        self.write_huffman(dist_idx as u16, 5);
        let dist_extra = DIST_EXTRA[dist_idx] as u32;
        if dist_extra > 0 {
            self.write_bits((dist_u16 - DIST_BASE[dist_idx]) as u32, dist_extra);
        }
    }

    fn finish_byte(&mut self) {
        if self.bits > 0 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.bits = 0;
        }
    }
}

#[inline]
fn hash3(data: &[u8], pos: usize, hash_bits: usize, hash_mask: usize) -> usize {
    let v = (data[pos] as usize)
        | ((data[pos + 1] as usize) << 8)
        | ((data[pos + 2] as usize) << 16);
    ((v.wrapping_mul(0x1e35_a7bd)) >> (24 - hash_bits)) & hash_mask
}

pub fn compress(input: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new(input.len() / 2 + 32);
    // RFC 1952 10-byte gzip header: ID1, ID2, CM=8 (deflate), FLG=0, MTIME=0, XFL=0, OS=255
    w.out
        .extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
    // RFC 1951 final block (BFINAL=1) with fixed Huffman codes (BTYPE=01) -> 0b011
    w.write_bits(0b011, 3);

    let len = input.len();
    // Use compact tables for small dynamic API payloads (~24 KiB vs 192 KiB).
    let (window_size, hash_bits, hash_size) = if len <= SMALL_WINDOW_SIZE {
        (SMALL_WINDOW_SIZE, SMALL_HASH_BITS, SMALL_HASH_SIZE)
    } else {
        (WINDOW_SIZE, HASH_BITS, HASH_SIZE)
    };
    let window_mask = window_size - 1;
    let hash_mask = hash_size - 1;

    let mut head = vec![u32::MAX; hash_size];
    let mut prev = vec![u32::MAX; window_size];
    let mut pos = 0usize;

    while pos < len {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + MIN_MATCH <= len {
            let h = hash3(input, pos, hash_bits, hash_mask);
            let mut candidate = head[h];
            prev[pos & window_mask] = candidate;
            head[h] = pos as u32;

            let max_len = (len - pos).min(MAX_MATCH);
            let mut steps = 0usize;
            while candidate != u32::MAX && steps < 16 {
                let cpos = candidate as usize;
                let dist = pos - cpos;
                if dist == 0 || dist > window_size {
                    break;
                }
                if input[cpos + best_len] == input[pos + best_len]
                    && input[cpos] == input[pos]
                    && input[cpos + 1] == input[pos + 1]
                    && input[cpos + 2] == input[pos + 2]
                {
                    let mut mlen = 3usize;
                    while mlen < max_len && input[cpos + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if best_len >= 64 || best_len == max_len {
                            break;
                        }
                    }
                }
                let next = prev[cpos & window_mask];
                if next >= candidate {
                    break;
                }
                candidate = next;
                steps += 1;
            }
        }

        if best_len >= MIN_MATCH {
            w.write_match(best_len, best_dist);
            let end = (pos + best_len).min(len);
            let mut p = pos + 1;
            while p + MIN_MATCH <= len && p < end {
                let h = hash3(input, p, hash_bits, hash_mask);
                prev[p & window_mask] = head[h];
                head[h] = p as u32;
                p += 1;
            }
            pos = end;
        } else {
            w.write_lit_len(input[pos] as u16);
            pos += 1;
        }
    }

    w.write_lit_len(256); // End of block
    w.finish_byte();
    w.out.extend_from_slice(&crc32_ieee(input).to_le_bytes());
    w.out.extend_from_slice(&(len as u32).to_le_bytes());
    w.out
}

#[allow(dead_code)]
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u64,
    bits: u32,
}

#[allow(dead_code)]
impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            acc: 0,
            bits: 0,
        }
    }

    #[inline]
    fn fill(&mut self, needed: u32) -> Result<(), &'static str> {
        while self.bits < needed {
            let Some(&b) = self.data.get(self.pos) else {
                return Err("unexpected EOF in deflate stream");
            };
            self.pos += 1;
            self.acc |= (b as u64) << self.bits;
            self.bits += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, count: u32) -> Result<u32, &'static str> {
        if count == 0 {
            return Ok(0);
        }
        self.fill(count)?;
        let val = (self.acc & ((1u64 << count) - 1)) as u32;
        self.acc >>= count;
        self.bits -= count;
        Ok(val)
    }

    #[inline]
    fn read_huffman_bits(&mut self, count: u32) -> Result<u16, &'static str> {
        let raw = self.read_bits(count)? as u16;
        Ok(raw.reverse_bits() >> (16 - count))
    }

    fn align_byte(&mut self) {
        let drop = self.bits & 7;
        self.acc >>= drop;
        self.bits -= drop;
    }

    fn read_fixed_lit_len(&mut self) -> Result<u16, &'static str> {
        let c7 = self.read_huffman_bits(7)?;
        if c7 <= 0b001_0111 {
            return Ok(256 + c7);
        }
        let c8 = (c7 << 1) | (self.read_bits(1)? as u16);
        if (0x0030..=0x00bf).contains(&c8) {
            return Ok(c8 - 0x0030);
        }
        if (0x00c0..=0x00c7).contains(&c8) {
            return Ok(280 + (c8 - 0x00c0));
        }
        let c9 = (c8 << 1) | (self.read_bits(1)? as u16);
        if (0x0190..=0x01ff).contains(&c9) {
            return Ok(144 + (c9 - 0x0190));
        }
        Err("invalid fixed huffman symbol")
    }
}

/// Decompress a gzip stream produced by `compress()` (RFC 1952 + RFC 1951 stored/fixed blocks).
#[allow(dead_code)]
pub fn decompress(gz: &[u8]) -> Result<Vec<u8>, &'static str> {
    if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 0x08 {
        return Err("invalid gzip header");
    }
    let flg = gz[3];
    if flg != 0 {
        return Err("unsupported gzip header flags");
    }
    let payload = &gz[10..gz.len() - 8];
    let trailer = &gz[gz.len() - 8..];
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]) as usize;

    let mut out = Vec::with_capacity(expected_size.min(4 * 1024 * 1024));
    let mut r = BitReader::new(payload);
    loop {
        let bfinal = r.read_bits(1)?;
        let btype = r.read_bits(2)?;
        match btype {
            0 => {
                r.align_byte();
                let len = r.read_bits(16)? as usize;
                let nlen = r.read_bits(16)? as usize;
                if (len ^ 0xffff) != nlen {
                    return Err("corrupt stored block");
                }
                for _ in 0..len {
                    out.push(r.read_bits(8)? as u8);
                }
            }
            1 => loop {
                let sym = r.read_fixed_lit_len()?;
                if sym < 256 {
                    out.push(sym as u8);
                } else if sym == 256 {
                    break;
                } else {
                    let len_idx = (sym - 257) as usize;
                    if len_idx >= LENGTH_BASE.len() {
                        return Err("invalid length symbol");
                    }
                    let length = LENGTH_BASE[len_idx] as usize
                        + r.read_bits(LENGTH_EXTRA[len_idx] as u32)? as usize;
                    let dist_idx = r.read_huffman_bits(5)? as usize;
                    if dist_idx >= DIST_BASE.len() {
                        return Err("invalid distance symbol");
                    }
                    let dist = DIST_BASE[dist_idx] as usize
                        + r.read_bits(DIST_EXTRA[dist_idx] as u32)? as usize;
                    if dist == 0 || dist > out.len() {
                        return Err("invalid back-reference distance");
                    }
                    let start = out.len() - dist;
                    for i in 0..length {
                        let b = out[start + i];
                        out.push(b);
                    }
                }
            },
            _ => return Err("unsupported deflate block type"),
        }
        if bfinal != 0 {
            break;
        }
    }
    if out.len() != expected_size || crc32_ieee(&out) != expected_crc {
        return Err("gzip checksum or size mismatch");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_compresses_text_and_validates_with_system_gunzip() {
        let sample = include_bytes!("dashboard.js");
        let gz = compress(sample);
        assert!(gz.starts_with(&[0x1f, 0x8b, 0x08]));
        assert!(
            gz.len() * 2 < sample.len(),
            "expected >50% compression on JS, got {} -> {}",
            sample.len(),
            gz.len()
        );
        assert_eq!(decompress(&gz).unwrap(), sample);
        // Verify exact byte-for-byte decompression using standard `gzip -dc` on Unix.
        let mut child = std::process::Command::new("gzip")
            .args(["-dc"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("gzip binary available in Linux test env");
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&gz).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "gzip -dc failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, sample);
    }

    #[test]
    fn gzip_handles_empty_and_small_inputs() {
        for input in [&b""[..], &b"a"[..], &b"hello world hello world"[..]] {
            let gz = compress(input);
            assert_eq!(decompress(&gz).unwrap(), input);
            let mut child = std::process::Command::new("gzip")
                .args(["-dc"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            child.stdin.take().unwrap().write_all(&gz).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, input);
        }
    }
}

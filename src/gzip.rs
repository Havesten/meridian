//! Minimal zero-dependency RFC 1951/1952 gzip compressor (LZ77 + Fixed Huffman)
//! used to compress embedded static Web UI assets lazily once per asset.

const WINDOW_SIZE: usize = 32_768;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const HASH_BITS: usize = 14;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;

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

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[inline]
fn hash3(data: &[u8], pos: usize) -> usize {
    let v = (data[pos] as usize)
        | ((data[pos + 1] as usize) << 8)
        | ((data[pos + 2] as usize) << 16);
    ((v.wrapping_mul(0x1e35_a7bd)) >> (24 - HASH_BITS)) & HASH_MASK
}

pub fn compress(input: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new(input.len() / 2 + 32);
    // RFC 1952 10-byte gzip header: ID1, ID2, CM=8 (deflate), FLG=0, MTIME=0, XFL=0, OS=255
    w.out
        .extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
    // RFC 1951 final block (BFINAL=1) with fixed Huffman codes (BTYPE=01) -> 0b011
    w.write_bits(0b011, 3);

    let len = input.len();
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; WINDOW_SIZE];
    let mut pos = 0usize;

    while pos < len {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + MIN_MATCH <= len {
            let h = hash3(input, pos);
            let mut candidate = head[h];
            prev[pos & (WINDOW_SIZE - 1)] = candidate;
            head[h] = pos as u32;

            let max_len = (len - pos).min(MAX_MATCH);
            let mut steps = 0usize;
            while candidate != u32::MAX && steps < 16 {
                let cpos = candidate as usize;
                let dist = pos - cpos;
                if dist == 0 || dist > WINDOW_SIZE {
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
                let next = prev[cpos & (WINDOW_SIZE - 1)];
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
                let h = hash3(input, p);
                prev[p & (WINDOW_SIZE - 1)] = head[h];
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

//! A raw DEFLATE encoder (`qcow2.write-compressed`; RFC 1951), the write-side twin of [`crate::inflate`].
//!
//! A compressed cluster is a raw DEFLATE stream (`qemuspecs:qcow2@v11.1.4§11`, the compression type 0 of `§2`), so the
//! encoder emits no zlib or gzip wrapper. It is deliberately small: a greedy LZ77 matcher over a hash chain (at most
//! 24 candidates per position, a 32 KiB window, RFC 1951 §1 and §3.2.5) feeding a single block of the fixed
//! Huffman codes (§3.2.6), or stored blocks (§3.2.4) when those would be no larger. Ratio is not the goal; the output
//! is correct, deterministic (a pure function of the input and the limit) and bounded: the matcher's tables are at
//! most 128 KiB plus 128 KiB whatever the input, and the output never exceeds the caller's limit.
//!
//! RFC 1951 §3.1.1: bytes are filled from the least significant bit. Data elements other than Huffman codes (the
//! block header, extra bits, LEN and NLEN) are packed starting with their least significant bit; Huffman codes are
//! packed starting with their most significant bit, so a code is bit reversed before it is put.

#![allow(clippy::cast_possible_truncation)] // every cast is of a value bounded by a table size, 258, 32768 or a byte

use alloc::vec;
use alloc::vec::Vec;

/// RFC 1951 §3.2.5: lengths run from 3 to 258.
const MIN_MATCH: usize = 3;
/// See [`MIN_MATCH`].
const MAX_MATCH: usize = 258;
/// RFC 1951 §3.2.5: distances run from 1 to 32 768.
const WINDOW: usize = 32768;
/// Candidates examined per position; bounds the time per input byte.
const MAX_CHAIN: usize = 24;
/// RFC 1951 §3.2.4: LEN is 16 bits, so a stored block holds at most 65 535 bytes.
const MAX_STORED: usize = 65535;
/// The largest hash table, `1 << 15` entries.
const MAX_HASH_BITS: u32 = 15;
/// A three byte match this far back costs more than three literals under the fixed codes, so it is not taken.
const FAR_SHORT_MATCH: usize = 4096;

/// RFC 1951 §3.2.5, the table of length codes 257 to 285: the smallest length of each code.
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
/// RFC 1951 §3.2.5: the extra bits of each length code.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// RFC 1951 §3.2.5, the table of distance codes 0 to 29: the smallest distance of each code.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// RFC 1951 §3.2.5: the extra bits of each distance code.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// The bytes a stored encoding of `n` input bytes takes: RFC 1951 §3.2.4, a one byte header (3 bits, padded) and
/// LEN and NLEN for each block, and one empty block for an empty input.
const fn stored_len(n: usize) -> usize {
    let blocks = if n == 0 { 1 } else { n.div_ceil(MAX_STORED) };
    n + 5 * blocks
}

/// Appends bits to a byte vector, giving up as soon as the output is longer than `limit`.
struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
    acc: u64,
    nbits: u32,
}

impl BitWriter<'_> {
    /// Put the low `n` bits (at most 32) of `value`, least significant first (RFC 1951 §3.1.1).
    fn put(&mut self, value: u32, n: u32) {
        self.acc |= u64::from(value) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    /// Put a Huffman code of `len` bits, most significant bit first (RFC 1951 §3.1.1).
    fn put_code(&mut self, code: u32, len: u32) {
        self.put(code.reverse_bits() >> (32 - len), len);
    }

    /// Pad to a byte boundary with zero bits.
    fn align(&mut self) {
        if self.nbits > 0 {
            self.put(0, 8 - self.nbits);
        }
    }

    fn over(&self) -> bool {
        self.out.len() > self.limit
    }

    /// RFC 1951 §3.2.6: the fixed code of literal/length symbol `sym` (0 to 285).
    fn symbol(&mut self, sym: u32) {
        match sym {
            0..=143 => self.put_code(0x30 + sym, 8),
            144..=255 => self.put_code(0x190 + (sym - 144), 9),
            256..=279 => self.put_code(sym - 256, 7),
            _ => self.put_code(0xC0 + (sym - 280), 8),
        }
    }

    /// RFC 1951 §3.2.5 and §3.2.6: a length and a distance, the distance codes being 5 bit fixed codes.
    fn pair(&mut self, len: usize, dist: usize) {
        // The largest code whose base does not exceed the value; length 258 is code 285, not 284 plus extra bits.
        let lc = LEN_BASE
            .iter()
            .rposition(|&b| usize::from(b) <= len)
            .unwrap_or(0);
        self.symbol(257 + lc as u32);
        self.put(
            (len - usize::from(LEN_BASE[lc])) as u32,
            u32::from(LEN_EXTRA[lc]),
        );
        let dc = DIST_BASE
            .iter()
            .rposition(|&b| usize::from(b) <= dist)
            .unwrap_or(0);
        self.put_code(dc as u32, 5);
        self.put(
            (dist - usize::from(DIST_BASE[dc])) as u32,
            u32::from(DIST_EXTRA[dc]),
        );
    }
}

/// A reusable DEFLATE encoder; holds the matcher's two tables so a caller encoding many clusters allocates once.
#[derive(Clone, Debug, Default)]
pub struct Deflater {
    /// `head[hash]` is the most recent position with that hash, plus one (0 means none).
    head: Vec<u32>,
    /// `prev[pos & mask]` is the position that preceded `pos` in its chain, plus one.
    prev: Vec<u32>,
}

impl Deflater {
    /// A new encoder; it allocates on first use, never more than 256 KiB.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            head: Vec::new(),
            prev: Vec::new(),
        }
    }

    /// Append to `out` a raw DEFLATE stream (one final block) that [`crate::inflate::inflate`] expands to `input`, if it
    /// is at most `limit` bytes long. Returns `false` and leaves `out` as it was when the stream would be longer than
    /// `limit`. Equal input and limit give equal bytes.
    ///
    /// The stream is the smaller of the fixed Huffman encoding (RFC 1951 §3.2.6) and the stored encoding (§3.2.4).
    pub fn compress(&mut self, input: &[u8], limit: usize, out: &mut Vec<u8>) -> bool {
        let start = out.len();
        let stored = stored_len(input.len());
        // The fixed encoding is abandoned once it is longer than the stored one or the limit.
        let cap = limit.min(stored);
        if self.fixed(input, start + cap, out) {
            return true;
        }
        out.truncate(start);
        if stored > limit {
            return false;
        }
        Self::stored(input, out);
        true
    }

    /// Fixed Huffman, greedy matching; `false` when the output passes `end` bytes.
    fn fixed(&mut self, input: &[u8], end: usize, out: &mut Vec<u8>) -> bool {
        let n = input.len();
        // Size the tables to the input, so a 512 byte cluster does not clear 128 KiB.
        let hash_bits = n.max(2).ilog2().clamp(8, MAX_HASH_BITS);
        self.head.clear();
        self.head.resize(1 << hash_bits, 0);
        let window = n.clamp(1, WINDOW).next_power_of_two();
        self.prev.clear();
        self.prev.resize(window, 0);
        let mask = window - 1;

        let mut w = BitWriter {
            out,
            limit: end,
            acc: 0,
            nbits: 0,
        };
        // RFC 1951 §3.2.3: BFINAL = 1, BTYPE = 01 (fixed Huffman).
        w.put(1, 1);
        w.put(1, 2);
        let hash = |p: usize| -> usize {
            let v = (u32::from(input[p]) << 16)
                | (u32::from(input[p + 1]) << 8)
                | u32::from(input[p + 2]);
            (v.wrapping_mul(0x9E37_79B1) >> (32 - hash_bits)) as usize
        };
        let mut pos = 0usize;
        while pos < n {
            let mut best = (0usize, 0usize);
            if pos + MIN_MATCH <= n {
                let h = hash(pos);
                let max_len = MAX_MATCH.min(n - pos);
                let mut cand = self.head[h] as usize;
                let mut steps = 0;
                while cand != 0 && steps < MAX_CHAIN {
                    let c = cand - 1;
                    let dist = pos - c;
                    if dist > WINDOW {
                        break;
                    }
                    let mut len = 0;
                    while len < max_len && input[c + len] == input[pos + len] {
                        len += 1;
                    }
                    if len > best.0 {
                        best = (len, dist);
                        if len == max_len {
                            break;
                        }
                    }
                    // A slot overwritten by a newer position (next > c) ends the chain: chains only go back.
                    let next = self.prev[c & mask] as usize;
                    if next == 0 || next > c {
                        break;
                    }
                    cand = next;
                    steps += 1;
                }
            }
            let (len, dist) = best;
            let take = len >= MIN_MATCH && (len > MIN_MATCH || dist <= FAR_SHORT_MATCH);
            let advance = if take { len } else { 1 };
            if take {
                w.pair(len, dist);
            } else {
                w.symbol(u32::from(input[pos]));
            }
            // Insert every position the token covers (the matcher needs three bytes to hash).
            for p in pos..pos + advance {
                if p + MIN_MATCH <= n {
                    let h = hash(p);
                    self.prev[p & mask] = self.head[h];
                    self.head[h] = u32::try_from(p + 1).unwrap_or(0); // an input over 4 GiB only loses matches
                }
            }
            pos += advance;
            if w.over() {
                return false;
            }
        }
        // RFC 1951 §3.2.6: the end-of-block symbol 256, then pad the last byte.
        w.symbol(256);
        w.align();
        !w.over()
    }

    /// Stored blocks, RFC 1951 §3.2.4: BFINAL and BTYPE 00 padded to a byte, LEN, NLEN, then the bytes.
    fn stored(input: &[u8], out: &mut Vec<u8>) {
        let mut rest = input;
        loop {
            let take = rest.len().min(MAX_STORED);
            let (now, later) = rest.split_at(take);
            out.push(u8::from(later.is_empty()));
            let len = take as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(now);
            rest = later;
            if rest.is_empty() {
                return;
            }
        }
    }
}

/// Compress `input` with a fresh [`Deflater`]; `None` when the stream would be longer than `limit`.
#[must_use]
pub fn deflate(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = vec![];
    Deflater::new()
        .compress(input, limit, &mut out)
        .then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::inflate;

    /// xorshift64*, deterministic.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }

    fn round_trip(data: &[u8]) -> Vec<u8> {
        let packed = deflate(data, usize::MAX).expect("no limit");
        let mut back = vec![0xAAu8; data.len()];
        inflate(&packed, &mut back).unwrap_or_else(|e| panic!("len {}: {e}", data.len()));
        assert_eq!(back, data, "len {}", data.len());
        packed
    }

    fn samples(len: usize, seed: u64) -> Vec<Vec<u8>> {
        let mut rng = Rng(seed | 1);
        let text = b"the quick brown fox jumps over the lazy dog ";
        vec![
            vec![0; len],
            vec![0x5a; len],
            (0..len).map(|i| text[i % text.len()]).collect(),
            (0..len)
                .map(|_| b"aaaabbbccd"[(rng.next() % 10) as usize])
                .collect(),
            (0..len).map(|_| rng.next() as u8).collect(),
            (0..len).map(|i| (i / 3) as u8).collect(),
            (0..len).map(|i| (i % 251) as u8).collect(),
            // matches at the far end of the window and beyond it
            (0..len).map(|i| ((i * i) >> 9) as u8).collect(),
        ]
    }

    #[test]
    fn round_trips_every_kind_of_data_at_edge_sizes() {
        let sizes = [
            0, 1, 2, 3, 4, 5, 257, 258, 259, 260, 511, 512, 513, 4095, 4096, 4097, 32767, 32768,
            32769, 65535, 65536, 65537, 100_000,
        ];
        for len in sizes {
            for data in samples(len, len as u64 + 1) {
                round_trip(&data);
            }
        }
    }

    #[test]
    fn round_trips_a_cluster_of_two_mib() {
        for data in samples(2 << 20, 9).into_iter().step_by(2) {
            round_trip(&data);
        }
    }

    #[test]
    fn long_runs_compress_to_almost_nothing() {
        let packed = round_trip(&vec![7u8; 65536]);
        assert!(packed.len() < 450, "{}", packed.len());
        let packed = round_trip(&vec![0u8; 4096]);
        assert!(packed.len() < 40, "{}", packed.len());
    }

    #[test]
    fn text_shrinks_and_noise_does_not() {
        let text: Vec<u8> = (0..4096).map(|i| b"hello, world! "[i % 14]).collect();
        assert!(round_trip(&text).len() < 100);
        let mut rng = Rng(5);
        let noise: Vec<u8> = (0..4096).map(|_| rng.next() as u8).collect();
        // Incompressible data is stored, so it grows by the 5 byte block header only.
        assert_eq!(round_trip(&noise).len(), noise.len() + 5);
    }

    #[test]
    fn the_limit_is_exact_and_a_failure_leaves_the_output_alone() {
        let text: Vec<u8> = (0..4096).map(|i| b"hello, world! "[i % 14]).collect();
        let size = deflate(&text, usize::MAX).unwrap().len();
        assert!(deflate(&text, size).is_some());
        assert!(deflate(&text, size - 1).is_none());
        let mut out = vec![1, 2, 3];
        let mut d = Deflater::new();
        assert!(!d.compress(&text, size - 1, &mut out));
        assert_eq!(out, [1, 2, 3]);
        assert!(d.compress(&text, size, &mut out));
        assert_eq!(out.len(), 3 + size);
        assert_eq!(&out[..3], [1, 2, 3]);
        // zero limit: nothing fits, not even the empty stream
        assert!(deflate(&[], 1).is_none());
        assert!(deflate(&[], 2).is_some());
        let mut rng = Rng(3);
        let noise: Vec<u8> = (0..1000).map(|_| rng.next() as u8).collect();
        assert!(deflate(&noise, 1004).is_none());
        assert!(deflate(&noise, 1005).is_some());
    }

    #[test]
    fn a_reused_encoder_gives_the_same_bytes_as_a_fresh_one() {
        let mut d = Deflater::new();
        for (i, data) in samples(5000, 4)
            .into_iter()
            .chain(samples(300, 8))
            .enumerate()
        {
            let mut out = vec![];
            assert!(d.compress(&data, usize::MAX, &mut out));
            assert_eq!(out, deflate(&data, usize::MAX).unwrap(), "{i}");
        }
    }

    #[test]
    fn every_length_and_distance_code_is_used_and_decodes() {
        // Matches of every length 3..=258 at the nearest distance, and of one length at every distance code boundary.
        let mut rng = Rng(11);
        let noise: Vec<u8> = (0..40_000).map(|_| rng.next() as u8).collect();
        for len in 3..=258usize {
            let mut data = noise[..600].to_vec();
            data.extend_from_within(100..100 + len);
            round_trip(&data);
        }
        for dist in DIST_BASE
            .iter()
            .flat_map(|&b| [b - 1, b, b + 1])
            .chain([32767, 32768])
            .filter(|&d| (1..=32768).contains(&d))
        {
            let dist = usize::from(dist);
            let mut data = noise[..dist].to_vec();
            for k in 0..20 {
                data.push(data[k]);
            }
            round_trip(&data);
        }
    }

    #[test]
    fn a_match_reaches_back_exactly_32768_bytes_and_no_further() {
        // A distinctive 24 byte phrase, a filler of one repeated byte (all its 3-grams share one hash slot, apart from
        // the phrase's), then the phrase again at distance `dist`: RFC 1951 §3.2.5 allows at most 32 768.
        let phrase: Vec<u8> = (0..24u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let build = |dist: usize| {
            let mut v = phrase.clone();
            v.resize(dist, 0xFF);
            v.extend_from_slice(&phrase);
            v
        };
        let sizes: Vec<usize> = [32767, 32768, 32769, 32770]
            .map(|dist| round_trip(&build(dist)).len())
            .to_vec();
        // inside the window the repeat is one match; one byte further it is 24 literals
        assert!(
            sizes[0] <= sizes[1] && sizes[1] + 15 < sizes[2],
            "{sizes:?}"
        );
        assert!(sizes[2] <= sizes[3] + 1, "{sizes:?}");
    }

    #[test]
    fn the_stored_encoding_alone_round_trips() {
        for len in [0usize, 1, 65534, 65535, 65536, 65537, 140_000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let mut out = vec![];
            Deflater::stored(&data, &mut out);
            assert_eq!(out.len(), stored_len(len));
            let mut back = vec![0u8; len];
            inflate(&out, &mut back).unwrap();
            assert_eq!(back, data);
        }
    }

    #[test]
    fn the_length_258_code_is_285() {
        // 1 literal then a 258 byte match at distance 1: 285 has no extra bits; coding it as 284 would not decode.
        let data = vec![9u8; 259];
        let packed = round_trip(&data);
        assert!(packed.len() < 10, "{}", packed.len());
    }
}

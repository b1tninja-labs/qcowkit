//! Raw DEFLATE decoding (RFC 1951) for compressed clusters (`qcow2.compressed`).
//!
//! A compressed cluster of an image with the default compression type is a raw DEFLATE stream without a zlib header
//! (`qemuspecs:qcow2@v11.1.4§2`, `compression_type` 0). Everything here is bounded: the code tables are fixed-size
//! arrays on the stack, the output is the caller's slice and the history window is that slice, so no length read from
//! the stream sizes an allocation.

use crate::error::Error;

/// RFC 1951 §3.2.2: code lengths are at most 15 bits.
const MAX_BITS: usize = 15;
/// RFC 1951 §3.2.5: literal/length symbols 0-285 are used; 286 and 287 take part in the fixed code only (§3.2.6¶2).
const MAX_LIT_SYMBOLS: usize = 288;
/// RFC 1951 §3.2.5: distance symbols 0-29 are used; 30 and 31 take part in the fixed code only (§3.2.6¶3).
const MAX_DIST_SYMBOLS: usize = 32;
/// RFC 1951 §3.2.7¶5: HLIT is 257 to 286 (a 5-bit field could say up to 288, which zlib and this decoder refuse).
const MAX_HLIT: usize = 286;
/// RFC 1951 §3.2.7¶5: HDIST is 1 to 32; symbols 30 and 31 never occur, so more than 30 is refused as zlib does.
const MAX_HDIST: usize = 30;
/// RFC 1951 §3.2.7: the code length alphabet has 19 symbols.
const CL_SYMBOLS: usize = 19;
/// RFC 1951 §3.2.7¶6: the order in which the code length code lengths are stored.
const CL_ORDER: [usize; CL_SYMBOLS] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
/// RFC 1951 §3.2.5¶2: base length of codes 257-285.
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
/// RFC 1951 §3.2.5¶2: extra bits of codes 257-285.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// RFC 1951 §3.2.5¶4: base distance of codes 0-29.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// RFC 1951 §3.2.5¶4: extra bits of distance codes 0-29.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Reads bits least significant first (RFC 1951 §3.1.1), one byte at a time, so a stored block can drop the partial
/// byte and continue at a byte boundary.
struct Bits<'a> {
    input: &'a [u8],
    pos: usize,
    buf: u32,
    count: u32,
}

impl<'a> Bits<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            buf: 0,
            count: 0,
        }
    }

    /// The next `n` bits (`n` at most 16), the first one read in the least significant position.
    fn bits(&mut self, n: u32) -> Result<u32, Error> {
        while self.count < n {
            let b = *self
                .input
                .get(self.pos)
                .ok_or(Error::Malformed("deflate stream is truncated"))?;
            self.pos += 1;
            self.buf |= u32::from(b) << self.count;
            self.count += 8;
        }
        let v = self.buf & ((1u32 << n) - 1);
        self.buf >>= n;
        self.count -= n;
        Ok(v)
    }

    /// Drop the bits left in the current byte (RFC 1951 §3.2.4: a stored block starts at a byte boundary). Whole
    /// bytes are never buffered ahead, so `pos` is then the next unread byte.
    const fn align(&mut self) {
        self.buf = 0;
        self.count = 0;
    }
}

/// A canonical Huffman code (RFC 1951 §3.2.2), kept as the number of codes of each length and the symbols in code
/// order, which is enough to decode one bit at a time.
struct Huffman<const N: usize> {
    count: [u16; MAX_BITS + 1],
    symbol: [u16; N],
}

impl<const N: usize> Huffman<N> {
    /// Build the code from `lengths` (one per symbol, 0 = unused).
    ///
    /// An over-subscribed set is an error. An incomplete set is accepted only when it has no code at all (a block
    /// that never uses the alphabet, RFC 1951 §3.2.7¶3) or a single code of length 1 (the one-distance-code case of
    /// the same paragraph); decoding with any unused code point fails.
    fn new(lengths: &[u8]) -> Result<Self, Error> {
        let mut h = Self {
            count: [0; MAX_BITS + 1],
            symbol: [0; N],
        };
        for &l in lengths {
            h.count[usize::from(l)] += 1;
        }
        let total = lengths.len() - usize::from(h.count[0]);
        if total == 0 {
            return Ok(h);
        }
        let mut left: i32 = 1;
        for &c in &h.count[1..] {
            left <<= 1;
            left -= i32::from(c);
            if left < 0 {
                return Err(Error::Malformed("deflate: over-subscribed Huffman code"));
            }
        }
        if left > 0 && !(total == 1 && h.count[1] == 1) {
            return Err(Error::Malformed("deflate: incomplete Huffman code"));
        }
        let mut offs = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offs[len + 1] = offs[len] + h.count[len];
        }
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let slot = &mut offs[usize::from(l)];
                // `sym` is below 288, so it fits u16; `slot` is below `total`.
                h.symbol[usize::from(*slot)] = u16::try_from(sym).unwrap_or(0);
                *slot += 1;
            }
        }
        Ok(h)
    }

    /// Decode one symbol, reading the code most significant bit first as RFC 1951 §3.1.1 packs Huffman codes.
    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, Error> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_BITS {
            // One bit, so 0 or 1.
            code |= i32::from(bits.bits(1)? == 1);
            let count = i32::from(self.count[len]);
            if code - count < first {
                let at = usize::try_from(index + (code - first))
                    .map_err(|_| Error::Malformed("deflate: bad Huffman code"))?;
                return self
                    .symbol
                    .get(at)
                    .copied()
                    .ok_or(Error::Malformed("deflate: bad Huffman code"));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(Error::Malformed("deflate: invalid Huffman code"))
    }
}

/// Decode the raw DEFLATE stream `input` (no zlib or gzip wrapper) into exactly `out.len()` bytes.
///
/// The stream's final block must end with the output full; bytes of `input` after it are ignored (a compressed cluster
/// is padded to a sector, `qemuspecs:qcow2@v11.1.4§11`). The output slice doubles as the 32 KiB history window, and
/// the only other memory used is a few kilobytes of code tables on the stack.
///
/// # Errors
/// [`Error::Malformed`] for a corrupt stream or one that does not produce exactly `out.len()` bytes.
pub fn inflate(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut bits = Bits::new(input);
    let mut written = 0usize;
    loop {
        // RFC 1951 §3.2.3: BFINAL then BTYPE, both read least significant bit first.
        let last = bits.bits(1)? == 1;
        match bits.bits(2)? {
            0 => stored(&mut bits, out, &mut written)?,
            1 => fixed(&mut bits, out, &mut written)?,
            2 => dynamic(&mut bits, out, &mut written)?,
            _ => return Err(Error::Malformed("deflate: reserved block type")),
        }
        if last {
            break;
        }
    }
    if written != out.len() {
        return Err(Error::Malformed(
            "deflate stream ends before the cluster is full",
        ));
    }
    Ok(())
}

/// RFC 1951 §3.2.4: LEN, NLEN (its one's complement), then LEN literal bytes.
fn stored(bits: &mut Bits<'_>, out: &mut [u8], written: &mut usize) -> Result<(), Error> {
    bits.align();
    let at = bits.pos;
    let head = bits
        .input
        .get(at..at + 4)
        .ok_or(Error::Malformed("deflate stream is truncated"))?;
    let len = u16::from_le_bytes([head[0], head[1]]);
    let nlen = u16::from_le_bytes([head[2], head[3]]);
    if nlen != !len {
        return Err(Error::Malformed("deflate: stored block length check"));
    }
    let len = usize::from(len);
    let start = at + 4;
    let src = bits
        .input
        .get(start..start + len)
        .ok_or(Error::Malformed("deflate stream is truncated"))?;
    let dst = out
        .get_mut(*written..*written + len)
        .ok_or(Error::Malformed("deflate output longer than the cluster"))?;
    dst.copy_from_slice(src);
    *written += len;
    bits.pos = start + len;
    Ok(())
}

/// RFC 1951 §3.2.6: the fixed codes.
fn fixed(bits: &mut Bits<'_>, out: &mut [u8], written: &mut usize) -> Result<(), Error> {
    let mut lengths = [0u8; MAX_LIT_SYMBOLS];
    lengths[..144].fill(8);
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths[280..].fill(8);
    let lit = Huffman::<MAX_LIT_SYMBOLS>::new(&lengths)?;
    let dist = Huffman::<MAX_DIST_SYMBOLS>::new(&[5u8; MAX_DIST_SYMBOLS])?;
    codes(bits, out, written, &lit, &dist)
}

/// RFC 1951 §3.2.7: the codes are in the block header.
fn dynamic(bits: &mut Bits<'_>, out: &mut [u8], written: &mut usize) -> Result<(), Error> {
    let nlen = bits.bits(5)? as usize + 257;
    let ndist = bits.bits(5)? as usize + 1;
    let ncode = bits.bits(4)? as usize + 4;
    if nlen > MAX_HLIT || ndist > MAX_HDIST {
        return Err(Error::Malformed(
            "deflate: too many length or distance codes",
        ));
    }
    let mut cl = [0u8; CL_SYMBOLS];
    for &slot in &CL_ORDER[..ncode] {
        // Three bits, so below 8.
        cl[slot] = u8::try_from(bits.bits(3)?).unwrap_or(0);
    }
    let cl_code = Huffman::<CL_SYMBOLS>::new(&cl)?;
    // §3.2.7¶12: one sequence of nlen + ndist lengths; a repeat may run from the first alphabet into the second.
    let mut lengths = [0u8; MAX_HLIT + MAX_HDIST];
    let total = nlen + ndist;
    let mut i = 0;
    while i < total {
        let sym = cl_code.decode(bits)?;
        let (value, repeat) = match sym {
            0..=15 => (u8::try_from(sym).unwrap_or(0), 1),
            16 => {
                if i == 0 {
                    return Err(Error::Malformed("deflate: repeat with no previous length"));
                }
                (lengths[i - 1], 3 + bits.bits(2)? as usize)
            }
            17 => (0, 3 + bits.bits(3)? as usize),
            _ => (0, 11 + bits.bits(7)? as usize),
        };
        if i + repeat > total {
            return Err(Error::Malformed("deflate: code lengths overrun"));
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    // §3.2.7¶11: the end-of-data symbol must have a code.
    if lengths[256] == 0 {
        return Err(Error::Malformed("deflate: no end-of-block code"));
    }
    let lit = Huffman::<MAX_LIT_SYMBOLS>::new(&lengths[..nlen])?;
    let dist = Huffman::<MAX_DIST_SYMBOLS>::new(&lengths[nlen..total])?;
    codes(bits, out, written, &lit, &dist)
}

/// The compressed data of one block (RFC 1951 §3.2.5): literals, and length/distance pairs copied from the output.
fn codes(
    bits: &mut Bits<'_>,
    out: &mut [u8],
    written: &mut usize,
    lit: &Huffman<MAX_LIT_SYMBOLS>,
    dist: &Huffman<MAX_DIST_SYMBOLS>,
) -> Result<(), Error> {
    loop {
        let sym = usize::from(lit.decode(bits)?);
        match sym {
            0..=255 => {
                let slot = out
                    .get_mut(*written)
                    .ok_or(Error::Malformed("deflate output longer than the cluster"))?;
                *slot = u8::try_from(sym).unwrap_or(0);
                *written += 1;
            }
            256 => return Ok(()),
            _ => {
                let k = sym - 257;
                if k >= LEN_BASE.len() {
                    return Err(Error::Malformed("deflate: bad length symbol"));
                }
                let len = usize::from(LEN_BASE[k]) + bits.bits(u32::from(LEN_EXTRA[k]))? as usize;
                let d = usize::from(dist.decode(bits)?);
                if d >= DIST_BASE.len() {
                    return Err(Error::Malformed("deflate: bad distance symbol"));
                }
                let distance =
                    usize::from(DIST_BASE[d]) + bits.bits(u32::from(DIST_EXTRA[d]))? as usize;
                if distance > *written {
                    return Err(Error::Malformed("deflate: distance before the start"));
                }
                if len > out.len() - *written {
                    return Err(Error::Malformed("deflate output longer than the cluster"));
                }
                // The regions may overlap (distance < len repeats the pattern), so copy byte by byte.
                for _ in 0..len {
                    out[*written] = out[*written - distance];
                    *written += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// LSB-first bit writer for hand-built streams.
    #[derive(Default)]
    struct W {
        bytes: Vec<u8>,
        n: u32,
    }
    impl W {
        fn bits(&mut self, v: u32, n: u32) {
            for i in 0..n {
                if self.n % 8 == 0 {
                    self.bytes.push(0);
                }
                let b = u8::try_from((v >> i) & 1).unwrap();
                *self.bytes.last_mut().unwrap() |= b << (self.n % 8);
                self.n += 1;
            }
        }
        /// A Huffman code, most significant bit first.
        fn code(&mut self, v: u32, n: u32) {
            for i in (0..n).rev() {
                self.bits((v >> i) & 1, 1);
            }
        }
        /// Fixed literal/length code for `sym` (RFC 1951 §3.2.6¶2).
        fn fixed(&mut self, sym: u32) {
            match sym {
                0..=143 => self.code(0x30 + sym, 8),
                144..=255 => self.code(0x190 + sym - 144, 9),
                256..=279 => self.code(sym - 256, 7),
                _ => self.code(0xc0 + sym - 280, 8),
            }
        }
        /// BFINAL = 1 and a fixed block header.
        fn fixed_header() -> Self {
            let mut w = Self::default();
            w.bits(1, 1);
            w.bits(1, 2);
            w
        }
    }

    fn run(input: &[u8], n: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0xeeu8; n];
        inflate(input, &mut out).map(|()| out)
    }

    fn stored_hello() -> Vec<u8> {
        let mut s = vec![0x01, 5, 0, 0xfa, 0xff];
        s.extend_from_slice(b"hello");
        s
    }

    #[test]
    fn stored_block() {
        let mut s = stored_hello();
        assert_eq!(run(&s, 5).unwrap(), b"hello");
        // Trailing bytes after the final block are ignored.
        s.extend_from_slice(&[9, 9, 9]);
        assert_eq!(run(&s, 5).unwrap(), b"hello");
    }

    #[test]
    fn stored_block_errors() {
        let mut bad_nlen = stored_hello();
        bad_nlen[4] = 0xfe;
        assert!(run(&bad_nlen, 5).is_err());
        let s = stored_hello();
        // Truncated data, truncated header, too long and too short for the output.
        assert!(run(&s[..7], 5).is_err());
        assert!(run(&s[..3], 5).is_err());
        assert!(run(&s, 4).is_err());
        assert!(run(&s, 6).is_err());
    }

    #[test]
    fn stored_blocks_after_other_bits() {
        // A non-final stored block of 2 bytes, then a final one: the second header starts at a byte boundary.
        let mut s = vec![0x00, 2, 0, 0xfd, 0xff, b'a', b'b'];
        s.extend_from_slice(&[0x01, 1, 0, 0xfe, 0xff, b'c']);
        assert_eq!(run(&s, 3).unwrap(), b"abc");
        // A fixed block, then a stored block whose header follows the partial byte of the first.
        let mut w = W::default();
        w.bits(0, 1);
        w.bits(1, 2);
        w.fixed(u32::from(b'x'));
        w.fixed(256);
        w.bits(1, 1);
        w.bits(0, 2);
        let mut s = w.bytes;
        s.extend_from_slice(&[1, 0, 0xfe, 0xff, b'y']);
        assert_eq!(run(&s, 2).unwrap(), b"xy");
    }

    #[test]
    fn fixed_block_known_stream() {
        // zlib's raw deflate of "hello" (fixed Huffman).
        let s = [0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
        assert_eq!(run(&s, 5).unwrap(), b"hello");
        assert!(run(&s, 4).is_err());
        assert!(run(&s, 6).is_err());
        assert!(run(&s[..4], 5).is_err());
    }

    #[test]
    fn fixed_block_with_overlapping_copy() {
        // 'a' then a match of length 9 at distance 1 gives ten 'a's.
        let mut w = W::fixed_header();
        w.fixed(u32::from(b'a'));
        w.fixed(263); // length 9
        w.code(0, 5); // distance symbol 0 = 1
        w.fixed(256);
        assert_eq!(run(&w.bytes, 10).unwrap(), b"aaaaaaaaaa");
        assert!(run(&w.bytes, 9).is_err());
        assert!(run(&w.bytes, 11).is_err());
    }

    #[test]
    fn fixed_block_extra_bits_and_the_longest_match() {
        // 3 literals, a length-258 match (symbol 285) at distance 3, then length 12 (symbol 265, extra bit 1) at
        // distance 6 (symbol 4, extra bit 1).
        let mut w = W::fixed_header();
        for c in *b"abc" {
            w.fixed(u32::from(c));
        }
        w.fixed(285);
        w.code(2, 5);
        w.fixed(265);
        w.bits(1, 1);
        w.code(4, 5);
        w.bits(1, 1);
        w.fixed(256);
        let out = run(&w.bytes, 3 + 258 + 12).unwrap();
        for (i, b) in out.iter().enumerate() {
            assert_eq!(*b, b"abc"[i % 3], "byte {i}");
        }
    }

    #[test]
    fn a_distance_before_the_start_is_refused() {
        let mut w = W::fixed_header();
        w.fixed(u32::from(b'a'));
        w.fixed(257); // length 3
        w.code(1, 5); // distance 2, but one byte written
        w.fixed(256);
        assert!(run(&w.bytes, 4).is_err());
        // The very first symbol is a match.
        let mut w = W::fixed_header();
        w.fixed(257);
        w.code(0, 5);
        w.fixed(256);
        assert!(run(&w.bytes, 3).is_err());
    }

    #[test]
    fn reserved_symbols_and_block_type() {
        // Block type 3.
        assert!(run(&[0x07, 0, 0, 0], 1).is_err());
        // Length symbol 286 and distance symbol 30 (the fixed codes can spell both).
        let mut w = W::fixed_header();
        w.fixed(u32::from(b'a'));
        w.fixed(286);
        w.code(0, 5);
        w.fixed(256);
        assert!(run(&w.bytes, 8).is_err());
        let mut w = W::fixed_header();
        w.fixed(u32::from(b'a'));
        w.fixed(257);
        w.code(30, 5);
        w.fixed(256);
        assert!(run(&w.bytes, 4).is_err());
    }

    #[test]
    fn empty_input_and_empty_output() {
        assert!(run(&[], 1).is_err());
        assert!(run(&[], 0).is_err());
        let mut w = W::fixed_header();
        w.fixed(256);
        assert_eq!(run(&w.bytes, 0).unwrap(), b"");
        assert!(run(&w.bytes, 1).is_err());
    }

    #[test]
    fn a_stream_without_a_final_block_is_refused() {
        let mut w = W::default();
        w.bits(0, 1);
        w.bits(1, 2);
        w.fixed(u32::from(b'a'));
        w.fixed(256);
        assert!(run(&w.bytes, 1).is_err());
    }

    #[test]
    fn huffman_code_completeness() {
        // Complete codes: 1 bit twice; the lengths 1..=15 then two more 15s fill the code exactly.
        assert!(Huffman::<288>::new(&[1, 1]).is_ok());
        let mut full: Vec<u8> = (1..=15).collect();
        full.extend([15]);
        assert!(Huffman::<288>::new(&full).is_ok(), "exactly complete");
        // One more 15-bit code is over-subscribed by 2^-15, the least possible.
        full.push(15);
        assert!(Huffman::<288>::new(&full).is_err(), "over by one slot");
        // Over-subscribed at once, and over-subscribed late.
        assert!(Huffman::<288>::new(&[1, 1, 1]).is_err());
        assert!(Huffman::<288>::new(&[1, 2, 2, 2]).is_err());
        // Incomplete: a lone 2-bit code, a 1-bit code and a 2-bit code, and 15 bits short by one slot.
        assert!(Huffman::<288>::new(&[2]).is_err());
        assert!(Huffman::<288>::new(&[1, 2]).is_err());
        let short: Vec<u8> = (1..=15).collect();
        assert!(Huffman::<288>::new(&short).is_err(), "short by one slot");
        // The two accepted incomplete codes: no code at all, and a single 1-bit code (RFC 1951 §3.2.7¶3).
        assert!(Huffman::<288>::new(&[0, 0, 0]).is_ok());
        assert!(Huffman::<288>::new(&[0, 1, 0]).is_ok());
        // The single code decodes from a 0 bit, and fails on a 1 bit, which no code uses.
        let one = Huffman::<288>::new(&[0, 1, 0]).unwrap();
        assert_eq!(one.decode(&mut Bits::new(&[0b0])).unwrap(), 1);
        assert!(one.decode(&mut Bits::new(&[0b1])).is_err());
        // With no code, nothing decodes.
        let none = Huffman::<288>::new(&[0, 0]).unwrap();
        assert!(none.decode(&mut Bits::new(&[0, 0, 0])).is_err());
    }

    const WORDS: [&[u8]; 7] = [
        b"alpha ",
        b"beta ",
        b"gamma ",
        b"delta ",
        b"qcow2 ",
        b"cluster ",
        b"\0\0\0\0",
    ];

    /// 120 words picked by a linear congruential generator; Python's `zlib.compressobj(9, 8, -15)` of the same
    /// bytes is [`DYNAMIC`], a dynamic Huffman block.
    fn dynamic_plain() -> Vec<u8> {
        let mut x: u32 = 1;
        let mut v = Vec::new();
        for _ in 0..120 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345) & 0x7fff_ffff;
            v.extend_from_slice(WORDS[((x >> 16) % 7) as usize]);
        }
        v
    }

    const DYNAMIC: [u8; 162] = [
        0x75, 0x51, 0x5b, 0x12, 0x83, 0x20, 0x0c, 0xf4, 0x28, 0x9c, 0xc1, 0x1b, 0x51, 0x65, 0xf4,
        0x03, 0xa7, 0x2f, 0x3a, 0x5e, 0xdf, 0xca, 0x36, 0x64, 0x97, 0xb6, 0x7e, 0x84, 0x10, 0x92,
        0x7d, 0xc4, 0x39, 0xe5, 0x12, 0xc3, 0x7d, 0xba, 0xee, 0x63, 0x98, 0xf2, 0xeb, 0x59, 0xd2,
        0x23, 0x5c, 0xd2, 0xbb, 0x34, 0x7c, 0xbe, 0x76, 0x89, 0xf9, 0xb6, 0xc6, 0xd6, 0x63, 0xe7,
        0xf9, 0xc2, 0x39, 0x90, 0xea, 0x90, 0x07, 0x8c, 0x2e, 0x71, 0xdb, 0x2c, 0x76, 0xa8, 0x67,
        0x36, 0x57, 0x25, 0x7e, 0x47, 0x23, 0xf0, 0x08, 0x15, 0x65, 0x34, 0xff, 0xd1, 0x86, 0x16,
        0x33, 0x60, 0x55, 0x60, 0xf4, 0xc8, 0x15, 0xa2, 0x37, 0x65, 0x27, 0x60, 0x59, 0x18, 0xb3,
        0xcb, 0xba, 0x94, 0x13, 0x0d, 0xa8, 0xa9, 0xaa, 0x26, 0xd9, 0xb7, 0xf3, 0xbd, 0x3e, 0x97,
        0x0a, 0x56, 0xb5, 0x27, 0x43, 0xcc, 0xc4, 0x42, 0xd5, 0x35, 0x3b, 0xc6, 0x3b, 0xe7, 0xbc,
        0x25, 0xf7, 0xc1, 0xd4, 0x2e, 0xc8, 0xdd, 0x89, 0x9c, 0x1a, 0x7e, 0xb9, 0xa6, 0x2d, 0x33,
        0x60, 0xff, 0x73, 0xd4, 0x8e, 0x12, 0xb0, 0x2d, 0xc0, 0xa1, 0x72, 0x00,
    ];

    #[test]
    fn dynamic_block_from_zlib() {
        let plain = dynamic_plain();
        assert_eq!(plain.len(), 699);
        assert_eq!(
            (DYNAMIC[0] >> 1) & 3,
            2,
            "the vector must be a dynamic block"
        );
        assert_eq!(run(&DYNAMIC, plain.len()).unwrap(), plain);
        // One byte short or long of output, and every proper prefix of the stream, fail.
        assert!(run(&DYNAMIC, plain.len() - 1).is_err());
        assert!(run(&DYNAMIC, plain.len() + 1).is_err());
        for cut in 0..DYNAMIC.len() - 1 {
            assert!(run(&DYNAMIC[..cut], plain.len()).is_err(), "prefix {cut}");
        }
    }

    #[test]
    fn corrupting_a_dynamic_stream_never_panics() {
        let plain = dynamic_plain();
        let mut bad = 0;
        for i in 0..DYNAMIC.len() {
            for bit in 0..8 {
                let mut s = DYNAMIC;
                s[i] ^= 1 << bit;
                match run(&s, plain.len()) {
                    Ok(o) if o == plain => {}
                    _ => bad += 1,
                }
            }
        }
        assert!(bad > DYNAMIC.len() * 7, "most flips must be noticed: {bad}");
    }

    /// A dynamic block header with the given HLIT, HDIST and HCLEN fields, the code length code lengths `cl` (in
    /// the order of symbols 0..19) and then the caller writes the lengths.
    fn dyn_header(hlit: u32, hdist: u32, cl: &[u32; 19]) -> W {
        let mut w = W::default();
        w.bits(1, 1);
        w.bits(2, 2);
        w.bits(hlit, 5);
        w.bits(hdist, 5);
        w.bits(15, 4);
        for s in CL_ORDER {
            w.bits(cl[s], 3);
        }
        w
    }

    /// Code length code of four 2-bit codes: symbols 0, 1, 2 and 18 get 00, 01, 10 and 11.
    fn cl4() -> [u32; 19] {
        let mut cl = [0u32; 19];
        for s in [0, 1, 2, 18] {
            cl[s] = 2;
        }
        cl
    }

    #[test]
    fn hand_built_dynamic_block() {
        // Literal/length: 'a' (97) 1 bit, 'b' (98) 2 bits, 256 2 bits; one distance code of 1 bit.
        let mut w = dyn_header(0, 0, &cl4());
        w.code(3, 2);
        w.bits(86, 7); // 97 zeros
        w.code(1, 2); // 'a': 1
        w.code(2, 2); // 'b': 2
        w.code(3, 2);
        w.bits(127, 7); // 138 zeros
        w.code(3, 2);
        w.bits(8, 7); // 19 zeros, through symbol 255
        w.code(2, 2); // 256: 2
        w.code(1, 2); // the one distance code, length 1
        // Canonical codes: 'a' = 0, 'b' = 10, 256 = 11.
        w.code(0, 1);
        w.code(0, 1);
        w.code(2, 2);
        w.code(3, 2);
        assert_eq!(run(&w.bytes, 3).unwrap(), b"aab");
    }

    #[test]
    fn hostile_dynamic_headers() {
        // HLIT of 29 asks for 286 codes (allowed); 30 asks for 287 and 31 for 288 (refused).
        for hlit in [30, 31] {
            let w = dyn_header(hlit, 0, &cl4());
            assert!(run(&w.bytes, 1).is_err(), "hlit {hlit}");
        }
        // HDIST of 30 asks for 31 distance codes, 31 for 32: refused.
        for hdist in [30, 31] {
            let w = dyn_header(0, hdist, &cl4());
            assert!(run(&w.bytes, 1).is_err(), "hdist {hdist}");
        }
        // Over-subscribed code length code: three 1-bit codes.
        let mut cl = [0u32; 19];
        cl[0] = 1;
        cl[1] = 1;
        cl[2] = 1;
        assert!(run(&dyn_header(0, 0, &cl).bytes, 1).is_err());
        // Incomplete code length code: one code of 2 bits.
        let mut cl = [0u32; 19];
        cl[0] = 2;
        assert!(run(&dyn_header(0, 0, &cl).bytes, 1).is_err());
        // All code length code lengths zero.
        assert!(run(&dyn_header(0, 0, &[0; 19]).bytes, 1).is_err());
        // Symbol 16 first: nothing to repeat. Use code length code 16 -> 1 bit, 0 -> 1 bit.
        let mut cl = [0u32; 19];
        cl[16] = 1;
        cl[0] = 1;
        let mut w = dyn_header(0, 0, &cl);
        w.code(1, 1); // symbol 16 (the larger code)
        w.bits(0, 2);
        assert!(run(&w.bytes, 1).is_err());
        // A repeat that runs past the end of the length sequence: 18 twice is 276 zeros, then 138 more is too many.
        let mut w = dyn_header(0, 0, &cl4());
        for _ in 0..4 {
            w.code(3, 2);
            w.bits(127, 7);
        }
        assert!(run(&w.bytes, 1).is_err());
        // No code for end of block (length 0 for symbol 256): 18 x 2 covers 0..276, then lengths for 276..258+...
        // is simpler to spell as: 138 + 138 zeros (0..275), 'a' = 1 and 'b' = 1 never reach 256 -> refused.
        let mut w = dyn_header(0, 0, &cl4());
        w.code(3, 2);
        w.bits(127, 7);
        w.code(3, 2);
        w.bits(127, 7);
        w.code(1, 2);
        w.code(1, 2);
        w.code(1, 2);
        w.code(1, 2);
        assert!(run(&w.bytes, 1).is_err());
    }

    /// A dynamic block with `hlit` and `hdist` fields as given, whose code lengths are `lens` (each 0, 1 or 2, coded
    /// by the four-symbol code length code), followed by the literal 'a' and the end of the block.
    fn dyn_block_with(hlit: u32, hdist: u32, lens: &[u32]) -> Vec<u8> {
        let mut w = dyn_header(hlit, hdist, &cl4());
        for &l in lens {
            w.code(l, 2);
        }
        // Canonical codes of the literal/length code used by both blocks below: 'a' = 0, then 256 = 10.
        w.code(0, 1);
        w.code(2, 2);
        w.bytes
    }

    #[test]
    fn the_symbol_count_fields_are_bounded() {
        // Literal/length: 'a' 1 bit, end of block 2 bits, one more 2-bit code at `last`; the end of block is 10.
        let lit = |count: usize, last: usize| {
            let mut v = vec![0u32; count];
            v[97] = 1;
            v[256] = 2;
            v[last] = 2;
            v
        };
        // 286 codes (HLIT = 29) are valid; 287 (HLIT = 30), with a code for symbol 286, are not.
        let mut lens = lit(286, 285);
        lens.push(0); // the one distance length
        assert_eq!(run(&dyn_block_with(29, 0, &lens), 1).unwrap(), b"a");
        let mut lens = lit(287, 286);
        lens.push(0);
        assert!(run(&dyn_block_with(30, 0, &lens), 1).is_err());
        // 30 distance codes (HDIST = 29) are valid; 31 (HDIST = 30), with a code for symbol 30, are not.
        for (hdist, n, ok) in [(29, 30, true), (30, 31, false)] {
            let mut lens = lit(258, 257);
            let mut dist = vec![0u32; n];
            dist[0] = 1;
            dist[n - 1] = 1;
            lens.extend(dist);
            let r = run(&dyn_block_with(1, hdist, &lens), 1);
            assert_eq!(r.is_ok(), ok, "hdist {hdist}: {r:?}");
        }
    }

    #[test]
    fn a_block_without_an_end_code_is_named_as_such() {
        // 'a' and 'b' have codes, symbol 256 has none: no stream can end the block.
        let mut lens = vec![0u32; 257];
        lens[97] = 1;
        lens[98] = 1;
        lens.push(0);
        let r = run(&dyn_block_with(0, 0, &lens), 1);
        assert!(
            matches!(r, Err(Error::Malformed(m)) if m.contains("end-of-block")),
            "{r:?}"
        );
    }

    #[test]
    fn hostile_literal_length_codes() {
        // Over-subscribed literal/length code: lengths 1,1,1 for symbols 0..3, 256 gets 1 too (via repeat).
        let mut w = dyn_header(0, 0, &cl4());
        for _ in 0..3 {
            w.code(1, 2);
        }
        w.code(3, 2);
        w.bits(127, 7);
        w.code(3, 2);
        w.bits(107, 7); // 118 zeros: 0..3 set, 3..259 would need 256 zeros; two 18s cover 256
        assert!(run(&w.bytes, 1).is_err());
        // Incomplete literal/length code with several codes: 'a' and 256 only get 2 bits each.
        let mut w = dyn_header(0, 0, &cl4());
        w.code(3, 2);
        w.bits(86, 7);
        w.code(2, 2); // 'a' = 2
        w.code(3, 2);
        w.bits(127, 7);
        w.code(3, 2);
        w.bits(8, 7);
        w.code(2, 2); // 256 = 2
        w.code(1, 2); // one distance code
        w.code(0, 8);
        assert!(run(&w.bytes, 1).is_err());
    }

    #[test]
    fn a_distance_code_that_is_not_defined_is_refused_when_used() {
        // Literal/length 'a' = 1 bit, 256 = 2 bits, 257 = 2 bits; no distance code at all (a literal-only block
        // per RFC 1951 §3.2.7¶3). Using the length symbol then needs a distance code and fails.
        let mut lens = [0u32; 258];
        lens[97] = 1;
        lens[256] = 2;
        lens[257] = 2;
        let mut w = dyn_header(1, 0, &cl4());
        for l in lens {
            // One code length symbol per entry: 0, 1 or 2 are symbols 00, 01, 10.
            w.code(l, 2);
        }
        w.code(0, 2); // the distance length: 0, no distance code
        // Canonical: 'a' = 0, 256 = 10, 257 = 11. 'a', then 257 (needs a distance), end.
        w.code(0, 1);
        w.code(3, 2);
        assert!(run(&w.bytes, 8).is_err());
        // Without the match the same block is a valid literal-only block.
        let mut w2 = dyn_header(1, 0, &cl4());
        for l in lens {
            w2.code(l, 2);
        }
        w2.code(0, 2);
        w2.code(0, 1);
        w2.code(2, 2);
        assert_eq!(run(&w2.bytes, 1).unwrap(), b"a");
    }
}

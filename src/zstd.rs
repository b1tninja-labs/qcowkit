//! Zstandard decoding (RFC 8878) for compressed clusters of images with the compression type bit
//! (`qcow2.compressed-zstd`).
//!
//! One frame is decoded straight into the caller's buffer, which doubles as the window: a match copies from bytes
//! already written to `out`. The decoder allocates only the literals buffer (at most 128 KiB, and never more than the
//! space left in `out`), up to three FSE tables of at most 512 entries and one Huffman table of at most 2048 entries;
//! no allocation is sized by a field of the frame. Every length read from the frame is checked against `out` and
//! the input before it is used.
//!
//! Supported: Zstandard frames with raw, RLE and compressed blocks; raw, RLE, Huffman (1 and 4 streams, direct and
//! FSE-compressed weights) and treeless literals; predefined, RLE, FSE-compressed and repeat sequence tables; repeat
//! offsets; the content checksum (verified when present). Refused with a named error: dictionaries, skippable
//! frames, a window above 64 MiB, a declared content size other than `out.len()`.
#![allow(
    // Every narrowing cast below is applied to a value that was masked, shifted or compared against a bound first.
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    // The format's parsers are long straight-line sequences of checked reads; splitting them hides the order.
    clippy::too_many_lines,
    clippy::similar_names
)]

use crate::error::Error;
use alloc::vec;
use alloc::vec::Vec;

const MAGIC: u32 = 0xFD2F_B528;
/// The largest block, compressed or decompressed (RFC 8878 `Block_Maximum_Size` without the window bound).
const BLOCK_MAX: usize = 128 * 1024;
/// The largest `Window_Size` accepted. Nothing is allocated from it; it only bounds what a frame may claim.
const MAX_WINDOW: u64 = 1 << 26;
/// The longest Huffman code the format allows.
const HUF_MAX_BITS: u32 = 11;

const MAX_LL_SYMBOL: usize = 36;
const MAX_ML_SYMBOL: usize = 53;
const MAX_OF_SYMBOL: usize = 32;

const LL_BASE: [u32; MAX_LL_SYMBOL] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u8; MAX_LL_SYMBOL] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ML_BASE: [u32; MAX_ML_SYMBOL] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u8; MAX_ML_SYMBOL] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

const LL_DEFAULT: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const ML_DEFAULT: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_DEFAULT: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

fn bad(what: &'static str) -> Error {
    Error::Malformed(what)
}

// ---------------------------------------------------------------------------------------------------------------
// Bit readers
// ---------------------------------------------------------------------------------------------------------------

/// The bytes at bit offset `at` of `data`, little-endian, zero past the end, shifted so bit `at` is bit 0.
fn load(data: &[u8], at: usize) -> u64 {
    let start = at >> 3;
    let mut buf = [0u8; 8];
    if start < data.len() {
        let end = (start + 8).min(data.len());
        buf[..end - start].copy_from_slice(&data[start..end]);
    }
    u64::from_le_bytes(buf) >> (at & 7)
}

/// A bitstream read from its last bit towards its first (FSE sequences, Huffman literals, FSE weights).
struct Rev<'a> {
    data: &'a [u8],
    /// Bits not yet consumed. Negative once the reader has run past the start of the stream.
    pos: i64,
}

impl<'a> Rev<'a> {
    /// Skip the padding and the sentinel `1` bit of the last byte; a zero last byte is corrupt.
    fn new(data: &'a [u8]) -> Result<Self, Error> {
        let last = *data.last().ok_or_else(|| bad("zstd: empty bitstream"))?;
        if last == 0 {
            return Err(bad("zstd: bitstream without a sentinel bit"));
        }
        let high = 7 - i64::from(last.leading_zeros());
        Ok(Self {
            data,
            pos: 8 * (data.len() as i64 - 1) + high,
        })
    }

    /// The next `n` (at most 32) bits without consuming them; bits before the start of the stream read as zero.
    fn peek(&self, n: u32) -> u64 {
        if n == 0 {
            return 0;
        }
        let mask = (1u64 << n) - 1;
        let lo = self.pos - i64::from(n);
        if lo >= 0 {
            load(self.data, lo as usize) & mask
        } else if self.pos <= 0 {
            0
        } else {
            ((load(self.data, 0) & ((1u64 << self.pos) - 1)) << (-lo)) & mask
        }
    }

    fn read(&mut self, n: u32) -> u64 {
        let v = self.peek(n);
        self.pos -= i64::from(n);
        v
    }
}

// ---------------------------------------------------------------------------------------------------------------
// FSE
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct FseEntry {
    base: u16,
    sym: u8,
    nbits: u8,
}

/// A decoding table of `1 << log` entries.
struct Fse {
    log: u32,
    e: Vec<FseEntry>,
}

impl Fse {
    fn rle(sym: u8) -> Self {
        Self {
            log: 0,
            e: vec![FseEntry {
                base: 0,
                sym,
                nbits: 0,
            }],
        }
    }

    fn entry(&self, state: usize) -> FseEntry {
        self.e[state & (self.e.len() - 1)]
    }

    /// The state that follows `state`, reading its bits from `rev`.
    fn next(&self, state: usize, rev: &mut Rev<'_>) -> usize {
        let e = self.entry(state);
        usize::from(e.base) + rev.read(u32::from(e.nbits)) as usize
    }

    /// Build the table from a normalized distribution (`-1` is "less than one") whose magnitudes sum to `1 << log`.
    fn build(norm: &[i16], log: u32) -> Result<Self, Error> {
        let size = 1usize << log;
        let mut e = vec![FseEntry::default(); size];
        let mut next = [0u32; 256];
        let mut high = size;
        for (s, &c) in norm.iter().enumerate() {
            if c == -1 {
                high = high
                    .checked_sub(1)
                    .ok_or_else(|| bad("zstd: FSE distribution overflows the table"))?;
                e[high].sym = s as u8;
                next[s] = 1;
            } else if c > 0 {
                next[s] = c as u32;
            }
        }
        let step = (size >> 1) + (size >> 3) + 3;
        let mask = size - 1;
        let mut pos = 0usize;
        for (s, &c) in norm.iter().enumerate() {
            for _ in 0..c.max(0) {
                e[pos].sym = s as u8;
                pos = (pos + step) & mask;
                let mut guard = 0;
                while pos >= high {
                    pos = (pos + step) & mask;
                    guard += 1;
                    if guard > size {
                        return Err(bad("zstd: FSE distribution does not fill the table"));
                    }
                }
            }
        }
        for cell in &mut e {
            let s = usize::from(cell.sym);
            let ns = next[s];
            next[s] += 1;
            if ns == 0 {
                return Err(bad("zstd: FSE table cell without a symbol"));
            }
            let nb = log - ns.ilog2();
            cell.nbits = nb as u8;
            cell.base = ((ns << nb) - size as u32) as u16;
        }
        Ok(Self { log, e })
    }
}

/// Read bits from the front of `data` (little-endian), zero past the end.
fn fwd(data: &[u8], at: usize, n: u32) -> i32 {
    (load(data, at) & ((1u64 << n) - 1)) as i32
}

/// Parse a normalized-count header (RFC 8878 FSE table description). Returns the counts, the number of symbols
/// described, the accuracy log and the bytes the header occupies.
fn read_ncount(
    data: &[u8],
    max_log: u32,
    max_symbols: usize,
) -> Result<([i16; 256], usize, u32, usize), Error> {
    let mut norm = [0i16; 256];
    let log = fwd(data, 0, 4) as u32 + 5;
    if log > max_log {
        return Err(bad("zstd: FSE accuracy log too large"));
    }
    let mut at = 4usize;
    let mut remaining: i32 = (1 << log) + 1;
    let mut threshold: i32 = 1 << log;
    let mut nbits: i32 = log as i32 + 1;
    let mut sym = 0usize;
    let mut prev_zero = false;
    while remaining > 1 {
        if at > data.len() * 8 {
            return Err(bad("zstd: FSE table description is truncated"));
        }
        if prev_zero {
            loop {
                let r = fwd(data, at, 2) as usize;
                at += 2;
                sym += r;
                if sym > max_symbols || at > data.len() * 8 {
                    return Err(bad("zstd: FSE table has too many symbols"));
                }
                if r != 3 {
                    break;
                }
            }
        }
        if sym >= max_symbols {
            return Err(bad("zstd: FSE table has too many symbols"));
        }
        let max = 2 * threshold - 1 - remaining;
        let low = fwd(data, at, (nbits - 1) as u32);
        let count = if low < max {
            at += (nbits - 1) as usize;
            low
        } else {
            let c = fwd(data, at, nbits as u32) & (2 * threshold - 1);
            at += nbits as usize;
            if c >= threshold { c - max } else { c }
        };
        let count = count - 1;
        let magnitude = count.abs();
        if magnitude > remaining {
            return Err(bad("zstd: FSE distribution exceeds the table"));
        }
        remaining -= magnitude;
        norm[sym] = count as i16;
        sym += 1;
        prev_zero = count == 0;
        while remaining < threshold {
            nbits -= 1;
            threshold >>= 1;
        }
    }
    if remaining != 1 {
        return Err(bad("zstd: FSE distribution does not fill the table"));
    }
    let used = at.div_ceil(8);
    if used > data.len() {
        return Err(bad("zstd: FSE table description is truncated"));
    }
    Ok((norm, sym, log, used))
}

// ---------------------------------------------------------------------------------------------------------------
// Huffman
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct HufEntry {
    sym: u8,
    nbits: u8,
}

struct Huf {
    bits: u32,
    tab: Vec<HufEntry>,
}

/// Parse a Huffman tree description at the start of `data` and build the decoding table; also returns its size.
fn read_huf(data: &[u8]) -> Result<(Huf, usize), Error> {
    let header = *data
        .first()
        .ok_or_else(|| bad("zstd: empty Huffman tree"))?;
    let mut weights = [0u8; 256];
    let listed;
    let used;
    if header >= 128 {
        listed = usize::from(header) - 127;
        let bytes = listed.div_ceil(2);
        let body = data
            .get(1..1 + bytes)
            .ok_or_else(|| bad("zstd: Huffman weights are truncated"))?;
        for i in 0..listed {
            let b = body[i / 2];
            weights[i] = if i % 2 == 0 { b >> 4 } else { b & 15 };
        }
        used = 1 + bytes;
    } else {
        let size = usize::from(header);
        let src = data
            .get(1..1 + size)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| bad("zstd: Huffman weights are truncated"))?;
        let (norm, nsym, log, hdr) = read_ncount(src, 6, 256)?;
        let table = Fse::build(&norm[..nsym], log)?;
        let mut rev = Rev::new(&src[hdr..])?;
        let mut s1 = rev.read(table.log) as usize;
        let mut s2 = rev.read(table.log) as usize;
        let mut n = 0usize;
        let mut push = |w: u8| -> Result<(), Error> {
            if n >= 255 {
                return Err(bad("zstd: too many Huffman weights"));
            }
            weights[n] = w;
            n += 1;
            Ok(())
        };
        loop {
            push(table.entry(s1).sym)?;
            s1 = table.next(s1, &mut rev);
            if rev.pos < 0 {
                push(table.entry(s2).sym)?;
                break;
            }
            push(table.entry(s2).sym)?;
            s2 = table.next(s2, &mut rev);
            if rev.pos < 0 {
                push(table.entry(s1).sym)?;
                break;
            }
        }
        listed = n;
        used = 1 + size;
    }
    // The last symbol's weight completes the sum to a power of two.
    let mut total = 0u32;
    for &w in &weights[..listed] {
        if u32::from(w) > HUF_MAX_BITS {
            return Err(bad("zstd: Huffman weight too large"));
        }
        if w > 0 {
            total += 1 << (w - 1);
        }
    }
    if total == 0 {
        return Err(bad("zstd: Huffman tree without symbols"));
    }
    let bits = 32 - total.leading_zeros();
    if bits > HUF_MAX_BITS {
        return Err(bad("zstd: Huffman code too long"));
    }
    let rest = (1u32 << bits) - total;
    if !rest.is_power_of_two() {
        return Err(bad("zstd: Huffman weights do not complete a power of two"));
    }
    weights[listed] = (rest.trailing_zeros() + 1) as u8;
    let symbols = listed + 1;

    let mut count = [0u32; 13];
    for &w in &weights[..symbols] {
        count[usize::from(w)] += 1;
    }
    let mut start = [0u32; 13];
    let mut acc = 0u32;
    for w in 1..=bits as usize {
        start[w] = acc;
        acc += count[w] << (w - 1);
    }
    if acc != 1 << bits {
        return Err(bad("zstd: Huffman table does not fill"));
    }
    let mut tab = vec![HufEntry::default(); 1 << bits];
    for (s, &w) in weights[..symbols].iter().enumerate() {
        if w == 0 {
            continue;
        }
        let w = usize::from(w);
        let len = bits + 1 - w as u32;
        let from = start[w] as usize;
        let n = 1usize << (w - 1);
        for cell in &mut tab[from..from + n] {
            *cell = HufEntry {
                sym: s as u8,
                nbits: len as u8,
            };
        }
        start[w] += n as u32;
    }
    Ok((Huf { bits, tab }, used))
}

impl Huf {
    /// Decode `dst.len()` symbols from one stream, which must be consumed exactly.
    fn stream(&self, data: &[u8], dst: &mut [u8]) -> Result<(), Error> {
        let mut rev = Rev::new(data)?;
        for d in dst {
            let e = self.tab[rev.peek(self.bits) as usize & (self.tab.len() - 1)];
            rev.pos -= i64::from(e.nbits);
            *d = e.sym;
        }
        if rev.pos != 0 {
            return Err(bad("zstd: Huffman stream not consumed exactly"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------------------------------------------

/// State carried from block to block of one frame.
struct Decoder {
    huf: Option<Huf>,
    ll: Option<Fse>,
    of: Option<Fse>,
    ml: Option<Fse>,
    rep: [usize; 3],
    lits: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Kind {
    Literals,
    Offsets,
    Matches,
}

impl Decoder {
    /// Decode the literals section at the start of `blk` into `self.lits`; returns the bytes it occupied.
    /// `limit` bounds the regenerated size (all literals end up in the output).
    fn literals(&mut self, blk: &[u8], limit: usize) -> Result<usize, Error> {
        let b0 = *blk
            .first()
            .ok_or_else(|| bad("zstd: empty compressed block"))?;
        let kind = b0 & 3;
        let format = (b0 >> 2) & 3;
        let at = |i: usize| -> Result<u32, Error> {
            blk.get(i)
                .map(|&b| u32::from(b))
                .ok_or_else(|| bad("zstd: literals header is truncated"))
        };
        if kind < 2 {
            let (header, regen) = match format {
                0 | 2 => (1, u32::from(b0 >> 3)),
                1 => (2, (u32::from(b0) >> 4) + (at(1)? << 4)),
                _ => (3, (u32::from(b0) >> 4) + (at(1)? << 4) + (at(2)? << 12)),
            };
            let regen = regen as usize;
            if regen > limit.min(BLOCK_MAX) {
                return Err(bad("zstd: literals larger than the block"));
            }
            self.lits.clear();
            if kind == 0 {
                let src = blk
                    .get(header..header + regen)
                    .ok_or_else(|| bad("zstd: raw literals are truncated"))?;
                self.lits.extend_from_slice(src);
                return Ok(header + regen);
            }
            let byte = *blk
                .get(header)
                .ok_or_else(|| bad("zstd: RLE literal is missing"))?;
            self.lits.resize(regen, byte);
            return Ok(header + 1);
        }
        let (header, regen, comp, streams) = match format {
            0 | 1 => {
                let v = at(0)? + (at(1)? << 8) + (at(2)? << 16);
                (
                    3,
                    (v >> 4) & 0x3FF,
                    (v >> 14) & 0x3FF,
                    if format == 0 { 1 } else { 4 },
                )
            }
            2 => {
                let v = at(0)? + (at(1)? << 8) + (at(2)? << 16) + (at(3)? << 24);
                (4, (v >> 4) & 0x3FFF, v >> 18, 4)
            }
            _ => {
                let v = u64::from(at(0)?)
                    + (u64::from(at(1)?) << 8)
                    + (u64::from(at(2)?) << 16)
                    + (u64::from(at(3)?) << 24)
                    + (u64::from(at(4)?) << 32);
                (5, ((v >> 4) & 0x3FFFF) as u32, (v >> 22) as u32, 4)
            }
        };
        let (regen, comp) = (regen as usize, comp as usize);
        if regen > limit.min(BLOCK_MAX) {
            return Err(bad("zstd: literals larger than the block"));
        }
        let src = blk
            .get(header..header + comp)
            .ok_or_else(|| bad("zstd: compressed literals are truncated"))?;
        let rest = if kind == 2 {
            let (huf, used) = read_huf(src)?;
            self.huf = Some(huf);
            &src[used..]
        } else {
            src
        };
        let huf = self
            .huf
            .as_ref()
            .ok_or_else(|| bad("zstd: treeless literals without a previous tree"))?;
        self.lits.clear();
        self.lits.resize(regen, 0);
        if streams == 1 {
            huf.stream(rest, &mut self.lits)?;
        } else {
            let jump = rest
                .get(..6)
                .ok_or_else(|| bad("zstd: jump table is truncated"))?;
            let s1 = usize::from(u16::from_le_bytes([jump[0], jump[1]]));
            let s2 = usize::from(u16::from_le_bytes([jump[2], jump[3]]));
            let s3 = usize::from(u16::from_le_bytes([jump[4], jump[5]]));
            let body = &rest[6..];
            if s1 + s2 + s3 > body.len() {
                return Err(bad("zstd: jump table exceeds the literals"));
            }
            let seg = regen.div_ceil(4);
            let last = regen
                .checked_sub(3 * seg)
                .ok_or_else(|| bad("zstd: too few literals for four streams"))?;
            let (d1, tail) = self.lits.split_at_mut(seg);
            let (d2, tail) = tail.split_at_mut(seg);
            let (d3, d4) = tail.split_at_mut(seg);
            debug_assert_eq!(d4.len(), last);
            huf.stream(&body[..s1], d1)?;
            huf.stream(&body[s1..s1 + s2], d2)?;
            huf.stream(&body[s1 + s2..s1 + s2 + s3], d3)?;
            huf.stream(&body[s1 + s2 + s3..], d4)?;
        }
        Ok(header + comp)
    }

    /// Choose or build the table of `kind` according to `mode`; returns the bytes the description occupied.
    fn table(&mut self, kind: Kind, mode: u8, data: &[u8]) -> Result<usize, Error> {
        let (max_symbols, max_log, default, default_log): (usize, u32, &[i16], u32) = match kind {
            Kind::Literals => (MAX_LL_SYMBOL, 9, &LL_DEFAULT, 6),
            Kind::Offsets => (MAX_OF_SYMBOL, 8, &OF_DEFAULT, 5),
            Kind::Matches => (MAX_ML_SYMBOL, 9, &ML_DEFAULT, 6),
        };
        let (table, used) = match mode {
            0 => (Fse::build(default, default_log)?, 0),
            1 => {
                let sym = *data
                    .first()
                    .ok_or_else(|| bad("zstd: RLE table symbol is missing"))?;
                if usize::from(sym) >= max_symbols {
                    return Err(bad("zstd: RLE table symbol out of range"));
                }
                (Fse::rle(sym), 1)
            }
            2 => {
                let (norm, nsym, log, used) = read_ncount(data, max_log, max_symbols)?;
                (Fse::build(&norm[..nsym], log)?, used)
            }
            _ => return Ok(0),
        };
        match kind {
            Kind::Literals => self.ll = Some(table),
            Kind::Offsets => self.of = Some(table),
            Kind::Matches => self.ml = Some(table),
        }
        Ok(used)
    }

    /// Decode one compressed block `blk`, appending its output to `out[*op..]`.
    fn block(
        &mut self,
        blk: &[u8],
        out: &mut [u8],
        op: &mut usize,
        block_max: usize,
    ) -> Result<(), Error> {
        let block_start = *op;
        let used = self.literals(blk, out.len() - *op)?;
        let seq = &blk[used..];
        let b0 = *seq
            .first()
            .ok_or_else(|| bad("zstd: sequences section is missing"))?;
        let (nseq, mut at) = if b0 == 0 {
            (0usize, 1usize)
        } else if b0 < 128 {
            (usize::from(b0), 1)
        } else if b0 < 255 {
            let b1 = *seq
                .get(1)
                .ok_or_else(|| bad("zstd: sequence count is truncated"))?;
            (((usize::from(b0) - 128) << 8) + usize::from(b1), 2)
        } else {
            let b1 = *seq
                .get(1)
                .ok_or_else(|| bad("zstd: sequence count is truncated"))?;
            let b2 = *seq
                .get(2)
                .ok_or_else(|| bad("zstd: sequence count is truncated"))?;
            (usize::from(b1) + (usize::from(b2) << 8) + 0x7F00, 3)
        };
        let lits = core::mem::take(&mut self.lits);
        let result = self.sequences(&lits, seq, nseq, &mut at, out, op, block_start, block_max);
        self.lits = lits;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn sequences(
        &mut self,
        lits: &[u8],
        seq: &[u8],
        nseq: usize,
        at: &mut usize,
        out: &mut [u8],
        op: &mut usize,
        block_start: usize,
        block_max: usize,
    ) -> Result<(), Error> {
        let mut lp = 0usize;
        if nseq == 0 {
            if seq.len() != *at {
                return Err(bad("zstd: bytes after a block without sequences"));
            }
        } else {
            let modes = *seq
                .get(*at)
                .ok_or_else(|| bad("zstd: symbol compression modes are missing"))?;
            *at += 1;
            if modes & 3 != 0 {
                return Err(bad("zstd: reserved bits of the compression modes are set"));
            }
            for (kind, mode) in [
                (Kind::Literals, modes >> 6),
                (Kind::Offsets, (modes >> 4) & 3),
                (Kind::Matches, (modes >> 2) & 3),
            ] {
                let rest = seq.get(*at..).unwrap_or(&[]);
                *at += self.table(kind, mode, rest)?;
            }
            let (Some(ll), Some(of), Some(ml)) = (&self.ll, &self.of, &self.ml) else {
                return Err(bad("zstd: repeat mode without a previous table"));
            };
            let stream = seq
                .get(*at..)
                .ok_or_else(|| bad("zstd: sequence bitstream is missing"))?;
            let mut rev = Rev::new(stream)?;
            let mut st_lit = rev.read(ll.log) as usize;
            let mut st_off = rev.read(of.log) as usize;
            let mut st_mat = rev.read(ml.log) as usize;
            let mut rep = self.rep;
            for i in 0..nseq {
                let code = u32::from(of.entry(st_off).sym);
                let off_value = (1u64 << code) + rev.read(code);
                let mc = usize::from(ml.entry(st_mat).sym);
                let match_len = ML_BASE[mc] as usize + rev.read(u32::from(ML_BITS[mc])) as usize;
                let lc = usize::from(ll.entry(st_lit).sym);
                let lit_len = LL_BASE[lc] as usize + rev.read(u32::from(LL_BITS[lc])) as usize;
                if i + 1 < nseq {
                    st_lit = ll.next(st_lit, &mut rev);
                    st_mat = ml.next(st_mat, &mut rev);
                    st_off = of.next(st_off, &mut rev);
                }
                if rev.pos < 0 {
                    return Err(bad("zstd: sequence bitstream is exhausted"));
                }

                let offset = if off_value > 3 {
                    let offset = (off_value - 3) as usize;
                    rep = [offset, rep[0], rep[1]];
                    offset
                } else {
                    let idx = off_value as usize - 1 + usize::from(lit_len == 0);
                    if idx == 0 {
                        rep[0]
                    } else {
                        let mut offset = if idx == 3 { rep[0] - 1 } else { rep[idx] };
                        if offset == 0 {
                            offset = 1; // the reference decoder forces a zero offset to 1
                        }
                        if idx >= 2 {
                            rep[2] = rep[1];
                        }
                        rep[1] = rep[0];
                        rep[0] = offset;
                        offset
                    }
                };

                if lit_len > lits.len() - lp {
                    return Err(bad("zstd: sequence takes more literals than the block has"));
                }
                let room = out.len() - *op;
                if lit_len > room || match_len > room - lit_len {
                    return Err(bad("zstd: sequences write past the end of the output"));
                }
                out[*op..*op + lit_len].copy_from_slice(&lits[lp..lp + lit_len]);
                lp += lit_len;
                *op += lit_len;
                if offset > *op {
                    return Err(bad("zstd: match offset reaches before the frame"));
                }
                let from = *op - offset;
                if offset >= match_len {
                    out.copy_within(from..from + match_len, *op);
                } else {
                    for k in 0..match_len {
                        out[*op + k] = out[from + k];
                    }
                }
                *op += match_len;
            }
            if rev.pos != 0 {
                return Err(bad("zstd: sequence bitstream not consumed exactly"));
            }
            self.rep = rep;
        }
        let tail = lits.len() - lp;
        if tail > out.len() - *op {
            return Err(bad("zstd: literals write past the end of the output"));
        }
        out[*op..*op + tail].copy_from_slice(&lits[lp..]);
        *op += tail;
        if *op - block_start > block_max {
            return Err(bad(
                "zstd: block decodes to more than the maximum block size",
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// xxHash64 (the content checksum)
// ---------------------------------------------------------------------------------------------------------------

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn rd64(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        d[at],
        d[at + 1],
        d[at + 2],
        d[at + 3],
        d[at + 4],
        d[at + 5],
        d[at + 6],
        d[at + 7],
    ])
}

fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

fn merge(acc: u64, val: u64) -> u64 {
    (acc ^ round(0, val)).wrapping_mul(P1).wrapping_add(P4)
}

/// XXH64 with seed 0.
fn xxh64(d: &[u8]) -> u64 {
    let mut p = 0usize;
    let mut h;
    if d.len() >= 32 {
        let mut v = [P1.wrapping_add(P2), P2, 0, 0u64.wrapping_sub(P1)];
        while p + 32 <= d.len() {
            for (k, lane) in v.iter_mut().enumerate() {
                *lane = round(*lane, rd64(d, p + 8 * k));
            }
            p += 32;
        }
        h = v[0]
            .rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18));
        for lane in v {
            h = merge(h, lane);
        }
    } else {
        h = P5;
    }
    h = h.wrapping_add(d.len() as u64);
    while p + 8 <= d.len() {
        h ^= round(0, rd64(d, p));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        p += 8;
    }
    if p + 4 <= d.len() {
        let k = u64::from(u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]));
        h ^= k.wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        p += 4;
    }
    while p < d.len() {
        h ^= u64::from(d[p]).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        p += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

// ---------------------------------------------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------------------------------------------

fn le(d: &[u8]) -> u64 {
    d.iter().rev().fold(0, |a, &b| (a << 8) | u64::from(b))
}

/// Decode the Zstandard frame at the start of `input` into exactly `out.len()` bytes. Bytes after the frame are
/// ignored (a compressed cluster is padded to a sector boundary).
///
/// The content checksum is verified when the frame carries one. Dictionaries, skippable frames, a window above
/// 64 MiB and a declared content size other than `out.len()` are refused.
///
/// # Errors
/// [`Error::Malformed`] for a corrupt frame or one that does not decode to exactly `out.len()` bytes;
/// [`Error::Unsupported`] for a frame that needs a dictionary; [`Error::TooLarge`] for a window above the cap.
pub fn decompress(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let magic = input
        .get(..4)
        .ok_or_else(|| bad("zstd: frame is truncated"))?;
    if le(magic) != u64::from(MAGIC) {
        return Err(bad("zstd: bad magic number"));
    }
    let fhd = *input
        .get(4)
        .ok_or_else(|| bad("zstd: frame is truncated"))?;
    if fhd & 0x08 != 0 {
        return Err(bad("zstd: reserved frame header bit is set"));
    }
    let single = fhd & 0x20 != 0;
    let checksum = fhd & 0x04 != 0;
    let mut p = 5usize;
    let mut window = 0u64;
    if !single {
        let wd = *input
            .get(p)
            .ok_or_else(|| bad("zstd: frame is truncated"))?;
        p += 1;
        let base = 1u64 << (10 + u32::from(wd >> 3));
        window = base + (base / 8) * u64::from(wd & 7);
    }
    let did_size = [0usize, 1, 2, 4][usize::from(fhd & 3)];
    let did = input
        .get(p..p + did_size)
        .ok_or_else(|| bad("zstd: frame is truncated"))?;
    if le(did) != 0 {
        return Err(Error::Unsupported("zstd dictionary"));
    }
    p += did_size;
    let fcs_size = match fhd >> 6 {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let fcs_bytes = input
        .get(p..p + fcs_size)
        .ok_or_else(|| bad("zstd: frame is truncated"))?;
    p += fcs_size;
    if fcs_size > 0 {
        let mut size = le(fcs_bytes);
        if fcs_size == 2 {
            size += 256;
        }
        if size != out.len() as u64 {
            return Err(bad("zstd: frame content size is not the expected size"));
        }
        if single {
            window = size;
        }
    }
    if window > MAX_WINDOW {
        return Err(Error::TooLarge("zstd window size"));
    }
    let block_max = usize::try_from(window).map_or(BLOCK_MAX, |w| w.min(BLOCK_MAX));

    let mut dec = Decoder {
        huf: None,
        ll: None,
        of: None,
        ml: None,
        rep: [1, 4, 8],
        lits: Vec::new(),
    };
    let mut op = 0usize;
    loop {
        let hdr = input
            .get(p..p + 3)
            .ok_or_else(|| bad("zstd: block header is truncated"))?;
        p += 3;
        let hdr = le(hdr) as usize;
        let last = hdr & 1 != 0;
        let kind = (hdr >> 1) & 3;
        let size = hdr >> 3;
        if kind == 3 {
            return Err(bad("zstd: reserved block type"));
        }
        // A compressed block is bounded by 128 KiB here and its decoded size by the window in `block`; real
        // encoders keep both below min(window, 128 KiB), but a tiny single-segment frame can carry a compressed
        // block a few bytes longer than its content.
        if size > BLOCK_MAX || (kind != 2 && size > block_max) {
            return Err(bad("zstd: block larger than the maximum block size"));
        }
        if kind == 1 {
            let byte = *input
                .get(p)
                .ok_or_else(|| bad("zstd: RLE block is truncated"))?;
            p += 1;
            out.get_mut(op..op + size)
                .ok_or_else(|| bad("zstd: frame decodes to more than the expected size"))?
                .fill(byte);
            op += size;
        } else {
            let body = input
                .get(p..p + size)
                .ok_or_else(|| bad("zstd: block is truncated"))?;
            p += size;
            if kind == 0 {
                out.get_mut(op..op + size)
                    .ok_or_else(|| bad("zstd: frame decodes to more than the expected size"))?
                    .copy_from_slice(body);
                op += size;
            } else {
                dec.block(body, out, &mut op, block_max)?;
            }
        }
        if last {
            break;
        }
    }
    if op != out.len() {
        return Err(bad("zstd: frame decodes to fewer bytes than expected"));
    }
    if checksum {
        let stored = input
            .get(p..p + 4)
            .ok_or_else(|| bad("zstd: content checksum is truncated"))?;
        if le(stored) != xxh64(out) & 0xFFFF_FFFF {
            return Err(bad("zstd: content checksum mismatch"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh64_known_vectors() {
        assert_eq!(xxh64(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"a"), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxh64(b"abc"), 0x44BC_2CF5_AD77_0999);
    }

    #[test]
    fn raw_and_rle_blocks() {
        // magic, descriptor 0x20 (single segment, 1-byte size 5), raw last block of 5 bytes
        let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 5, 0x29, 0, 0];
        f.extend_from_slice(b"hello");
        let mut out = [0u8; 5];
        decompress(&f, &mut out).unwrap();
        assert_eq!(&out, b"hello");
        let rle = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 4, 0x23, 0, 0, 0x7A];
        let mut out = [0u8; 4];
        decompress(&rle, &mut out).unwrap();
        assert_eq!(&out, b"zzzz");
    }
}

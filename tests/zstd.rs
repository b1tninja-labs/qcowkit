//! `qcow2.compressed-zstd`: the public `qcowkit::zstd::decompress`.
//!
//! Three kinds of test. Hand-built frames (a small encoder in this file) pin each block, literals and sequence mode
//! and the error paths. Recorded frames from `zstd` 1.6.0 (`tests/oracle/recorded/zstd`, made by
//! `tests/oracle/make-zstd.sh`) are the real-encoder check that runs everywhere. The live oracle test generates
//! content up to 2 MiB and compresses it with `zstd` at levels 1-19 (and a few other settings); it prints `SKIPPED` and
//! passes when `zstd` is neither on PATH nor in WSL distro `archlinux`.

#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use qcowkit::Error;
use qcowkit::zstd::decompress;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// ---------------------------------------------------------------------------------------------------------------
// A deterministic generator
// ---------------------------------------------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 11) as usize % n
    }
}

fn run(decoded: &mut Vec<u8>, frame: &[u8], size: usize) -> Result<(), Error> {
    decoded.clear();
    decoded.resize(size, 0);
    decompress(frame, decoded)
}

// ---------------------------------------------------------------------------------------------------------------
// A small encoder for hand-built frames
// ---------------------------------------------------------------------------------------------------------------

/// Bits appended from the least significant end of the stream; `finish` adds the sentinel bit.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    n: usize,
}

impl Bits {
    fn put(&mut self, value: u64, count: usize) {
        for i in 0..count {
            if self.n % 8 == 0 {
                self.bytes.push(0);
            }
            if value >> i & 1 != 0 {
                *self.bytes.last_mut().unwrap() |= 1 << (self.n % 8);
            }
            self.n += 1;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.put(1, 1);
        self.bytes
    }
}

const LL_BASE: [(usize, usize); 36] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 0),
    (12, 0),
    (13, 0),
    (14, 0),
    (15, 0),
    (16, 1),
    (18, 1),
    (20, 1),
    (22, 1),
    (24, 2),
    (28, 2),
    (32, 3),
    (40, 3),
    (48, 4),
    (64, 6),
    (128, 7),
    (256, 8),
    (512, 9),
    (1024, 10),
    (2048, 11),
    (4096, 12),
    (8192, 13),
    (16384, 14),
    (32768, 15),
    (65536, 16),
];

fn ml_code_table() -> Vec<(usize, usize)> {
    let mut t: Vec<(usize, usize)> = (0..32).map(|c| (c + 3, 0)).collect();
    let rest = [
        (35, 1),
        (37, 1),
        (39, 1),
        (41, 1),
        (43, 2),
        (47, 2),
        (51, 3),
        (59, 3),
        (67, 4),
        (83, 4),
        (99, 5),
        (131, 7),
        (259, 8),
        (515, 9),
        (1027, 10),
        (2051, 11),
        (4099, 12),
        (8195, 13),
        (16387, 14),
        (32771, 15),
        (65539, 16),
    ];
    t.extend(rest);
    t
}

fn block_header(last: bool, kind: u32, size: usize) -> [u8; 3] {
    let v = u32::from(last) | kind << 1 | (size as u32) << 3;
    [v as u8, (v >> 8) as u8, (v >> 16) as u8]
}

/// A single-segment frame with a 4-byte content size.
fn frame(content: usize, flags: u8, blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0xA0 | flags];
    f.extend_from_slice(&(content as u32).to_le_bytes());
    for b in blocks {
        f.extend_from_slice(b);
    }
    f
}

fn raw_block(last: bool, data: &[u8]) -> Vec<u8> {
    let mut b = block_header(last, 0, data.len()).to_vec();
    b.extend_from_slice(data);
    b
}

fn compressed_block(last: bool, content: &[u8]) -> Vec<u8> {
    let mut b = block_header(last, 2, content.len()).to_vec();
    b.extend_from_slice(content);
    b
}

/// A raw literals section header (1 to 3 bytes) followed by the literals.
fn raw_literals(lits: &[u8]) -> Vec<u8> {
    let n = lits.len();
    let mut s = if n < 32 {
        vec![(n << 3) as u8]
    } else if n < 4096 {
        vec![(1 << 2) | ((n & 15) << 4) as u8, (n >> 4) as u8]
    } else {
        vec![
            (3 << 2) | ((n & 15) << 4) as u8,
            (n >> 4) as u8,
            (n >> 12) as u8,
        ]
    };
    s.extend_from_slice(lits);
    s
}

/// The sequences of a block as the reference arithmetic of RFC 8878 §3.1.1.5 defines them, written independently of
/// the decoder: a plain list of the three repeated offsets.
fn execute(
    lits: &[u8],
    seqs: &[(usize, u32, usize)],
    rep: &mut Vec<usize>,
    out: &mut Vec<u8>,
) -> Option<()> {
    let mut at = 0;
    for &(ll, value, ml) in seqs {
        out.extend_from_slice(lits.get(at..at + ll)?);
        at += ll;
        let offset = if value > 3 {
            let o = value as usize - 3;
            rep.insert(0, o);
            rep.truncate(3);
            o
        } else {
            let pick = value as usize + usize::from(ll == 0); // 1..=4
            if pick == 4 {
                let o = rep[0] - 1;
                rep.insert(0, o);
                rep.truncate(3);
                o
            } else {
                let o = rep.remove(pick - 1);
                rep.insert(0, o);
                o
            }
        };
        if offset == 0 || offset > out.len() {
            return None;
        }
        for _ in 0..ml {
            out.push(out[out.len() - offset]);
        }
    }
    out.extend_from_slice(&lits[at..]);
    Some(())
}

/// A compressed block with raw literals and RLE-mode sequence tables, so every sequence shares the three codes and
/// only the extra bits vary. `modes` is `0x54` (all RLE); a block that repeats the tables passes `0xFC` and no codes.
fn rle_sequences_block(
    lits: &[u8],
    codes: Option<(usize, usize, usize)>,
    seqs: &[(usize, u32, usize)],
    codes3: (usize, usize, usize),
) -> Vec<u8> {
    rle_sequences_block_padded(lits, codes, seqs, codes3, 0)
}

/// As [`rle_sequences_block`], with `pad` unread zero bits at the start of the bitstream (which a decoder must refuse).
fn rle_sequences_block_padded(
    lits: &[u8],
    codes: Option<(usize, usize, usize)>,
    seqs: &[(usize, u32, usize)],
    (ll_code, of_code, ml_code): (usize, usize, usize),
    pad: usize,
) -> Vec<u8> {
    let mut b = raw_literals(lits);
    assert!(seqs.len() < 128 && !seqs.is_empty());
    b.push(seqs.len() as u8);
    match codes {
        Some((l, o, m)) => {
            b.push(0x54);
            b.extend_from_slice(&[l as u8, o as u8, m as u8]);
        }
        None => b.push(0xFC),
    }
    let ml_table = ml_code_table();
    let mut bits = Bits::default();
    bits.put(0, pad);
    for &(ll, value, ml) in seqs.iter().rev() {
        let (ll_base, ll_bits) = LL_BASE[ll_code];
        bits.put((ll - ll_base) as u64, ll_bits);
        let (ml_base, ml_bits) = ml_table[ml_code];
        bits.put((ml - ml_base) as u64, ml_bits);
        bits.put(u64::from(value) - (1 << of_code), of_code);
    }
    b.extend_from_slice(&bits.finish());
    b
}

/// Random sequences that all use the given codes (so each is encodable with RLE tables), over `lits`.
fn random_sequences(rng: &mut Rng, codes: (usize, usize, usize)) -> Vec<(usize, u32, usize)> {
    let ml_table = ml_code_table();
    let n = 1 + rng.below(8);
    (0..n)
        .map(|_| {
            let (lb, lbits) = LL_BASE[codes.0];
            let ll = lb + rng.below(1 << lbits);
            let (mb, mbits) = ml_table[codes.2];
            let ml = mb + rng.below(1 << mbits);
            let value = (1u32 << codes.1) + rng.below(1 << codes.1) as u32;
            (ll, value, ml)
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Hand-built frames
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn raw_rle_and_multi_block_frames() {
    let blocks = vec![
        raw_block(false, b"hello "),
        compressed_block(false, &[0x00, 0x00]), // raw literals of 0 bytes, no sequences
        {
            let mut b = block_header(false, 1, 5).to_vec();
            b.push(b'!');
            b
        },
        raw_block(true, b" end"),
    ];
    let f = frame(15, 0, &blocks);
    let mut out = Vec::new();
    run(&mut out, &f, 15).unwrap();
    assert_eq!(out, b"hello !!!!! end");
    // bytes after the frame are ignored
    let mut padded = f.clone();
    padded.extend_from_slice(&[0xAA; 100]);
    run(&mut out, &padded, 15).unwrap();
    assert_eq!(out, b"hello !!!!! end");
}

#[test]
fn empty_frame() {
    let f = frame(0, 0, &[raw_block(true, b"")]);
    decompress(&f, &mut []).unwrap();
}

#[test]
fn rle_sequences_and_repeat_offsets_match_the_reference_arithmetic() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let mut out = Vec::new();
    let mut frames = 0;
    for round in 0..600 {
        // codes: literal length 2 or 16 (1 extra bit), offset code 0..=3, match length codes with 0 to 4 extra bits
        let ll_code = [2, 16, 16, 0][rng.below(4)];
        let of_code = rng.below(4);
        let ml_code = [0, 1, 32, 33, 40][rng.below(5)];
        let codes = (ll_code, of_code, ml_code);
        // A raw block first, so that even sequences without literals have history to match against (raw blocks leave
        // the repeated offsets alone).
        let history: Vec<u8> = (0..40).map(|_| rng.next() as u8).collect();
        let mut expected = history.clone();
        let mut rep = vec![1, 4, 8];
        let mut contents: Vec<Vec<u8>> = Vec::new();
        for _ in 0..=rng.below(3) {
            let lits: Vec<u8> = (0..150 + rng.below(40)).map(|_| rng.next() as u8).collect();
            let seqs = random_sequences(&mut rng, codes);
            let (mut try_rep, mut try_out) = (rep.clone(), expected.clone());
            if execute(&lits, &seqs, &mut try_rep, &mut try_out).is_none() {
                continue; // an offset reaching before the frame or more literals than the block has
            }
            let first = contents.is_empty();
            contents.push(rle_sequences_block(
                &lits,
                first.then_some(codes),
                &seqs,
                codes,
            ));
            (rep, expected) = (try_rep, try_out);
        }
        if contents.is_empty() {
            continue;
        }
        let n = contents.len();
        let mut blocks = vec![raw_block(false, &history)];
        blocks.extend(
            contents
                .iter()
                .enumerate()
                .map(|(i, c)| compressed_block(i == n - 1, c)),
        );
        let f = frame(expected.len(), 0, &blocks);
        run(&mut out, &f, expected.len()).unwrap_or_else(|e| panic!("round {round}: {e}"));
        assert_eq!(out, expected, "round {round}");
        frames += 1;
    }
    assert!(frames > 200, "only {frames} usable frames");
}

#[test]
fn compressed_block_bytes_are_built_into_frames() {
    // one literal run "abcdabcd", one sequence: ll 4, offset value 7 (offset 4), match length 4 -> "abcdabcdabcd"... via
    // RLE tables: ll code 4 (4), of code 2 with extra 3 (value 7), ml code 1 (4)
    let lits = b"abcd";
    let seqs = [(4usize, 7u32, 4usize)];
    let block = rle_sequences_block(lits, Some((4, 2, 1)), &seqs, (4, 2, 1));
    let f = frame(8, 0, &[compressed_block(true, &block)]);
    let mut out = Vec::new();
    run(&mut out, &f, 8).unwrap();
    assert_eq!(out, b"abcdabcd");
}

#[test]
fn rle_literals_and_raw_literal_size_formats() {
    for n in [0usize, 31, 32, 4095, 4096, 20000] {
        let lits: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
        let mut content = raw_literals(&lits);
        content.push(0); // no sequences
        let f = frame(n, 0, &[compressed_block(true, &content)]);
        let mut out = Vec::new();
        run(&mut out, &f, n).unwrap();
        assert_eq!(out, lits, "raw literals of {n}");
    }
    for n in [1usize, 31, 32, 4095, 4096, 100_000] {
        // RLE literals: type 1; sizes in the same three formats
        let mut content = if n < 32 {
            vec![(n << 3) as u8 | 1]
        } else if n < 4096 {
            vec![(1 << 2) | 1 | ((n & 15) << 4) as u8, (n >> 4) as u8]
        } else {
            vec![
                (3 << 2) | 1 | ((n & 15) << 4) as u8,
                (n >> 4) as u8,
                (n >> 12) as u8,
            ]
        };
        content.push(0x5A);
        content.push(0);
        let f = frame(n, 0, &[compressed_block(true, &content)]);
        let mut out = Vec::new();
        run(&mut out, &f, n).unwrap();
        assert!(out.iter().all(|&b| b == 0x5A), "RLE literals of {n}");
    }
}

// --- Huffman literals ----------------------------------------------------------------------------------------

/// The Huffman code of the tree with weights [4, 3, 2, 0, 1] and the deduced last weight 1 (RFC 8878 §4.2.1).
fn code_of(sym: u8) -> (u64, usize) {
    match sym {
        0 => (0b1, 1),
        1 => (0b01, 2),
        2 => (0b001, 3),
        4 => (0b0000, 4),
        5 => (0b0001, 4),
        _ => unreachable!(),
    }
}

fn huffman_stream(syms: &[u8]) -> Vec<u8> {
    let mut bits = Bits::default();
    for &s in syms.iter().rev() {
        let (code, len) = code_of(s);
        bits.put(code, len);
    }
    bits.finish()
}

fn random_symbols(rng: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| [0u8, 1, 2, 4, 5][rng.below(5)]).collect()
}

/// A compressed (or treeless) literals section; `tree` is `Some` for the first block of a frame.
fn huffman_literals(tree: Option<&[u8]>, syms: &[u8], four: bool) -> Vec<u8> {
    let mut payload = tree.map(<[u8]>::to_vec).unwrap_or_default();
    if four {
        let seg = syms.len().div_ceil(4);
        let at = |i: usize| (i * seg).min(syms.len());
        let streams: Vec<Vec<u8>> = (0..4)
            .map(|i| huffman_stream(&syms[at(i)..if i == 3 { syms.len() } else { at(i + 1) }]))
            .collect();
        for s in &streams[..3] {
            payload.extend_from_slice(&(s.len() as u16).to_le_bytes());
        }
        for s in &streams {
            payload.extend_from_slice(s);
        }
    } else {
        payload.extend_from_slice(&huffman_stream(syms));
    }
    let kind = if tree.is_some() { 2u32 } else { 3 };
    let format = u32::from(four);
    let v = kind | format << 2 | (syms.len() as u32) << 4 | (payload.len() as u32) << 14;
    let mut s = vec![v as u8, (v >> 8) as u8, (v >> 16) as u8];
    s.extend_from_slice(&payload);
    s
}

#[test]
fn huffman_literals_one_and_four_streams_and_treeless() {
    // weights 4 3 2 0 1 stored directly: header byte 127 + 5, then two nibbles per byte
    let tree = [132u8, 0x43, 0x20, 0x10];
    let mut rng = Rng(99);
    let mut out = Vec::new();
    for round in 0..200 {
        let n1 = 6 + rng.below(300);
        let n2 = 6 + rng.below(300);
        let a = random_symbols(&mut rng, n1);
        let b = random_symbols(&mut rng, n2);
        let mut c1 = huffman_literals(Some(&tree), &a, round % 2 == 0);
        c1.push(0);
        let mut c2 = huffman_literals(None, &b, round % 3 == 0);
        c2.push(0);
        let f = frame(
            n1 + n2,
            0,
            &[compressed_block(false, &c1), compressed_block(true, &c2)],
        );
        run(&mut out, &f, n1 + n2).unwrap_or_else(|e| panic!("round {round}: {e}"));
        let mut expected = a.clone();
        expected.extend_from_slice(&b);
        assert_eq!(out, expected, "round {round}");
    }
}

#[test]
fn treeless_literals_without_a_tree_are_refused() {
    let syms = [0u8, 1, 2, 4, 5, 0, 1];
    let mut c = huffman_literals(None, &syms, false);
    c.push(0);
    let f = frame(syms.len(), 0, &[compressed_block(true, &c)]);
    assert!(decompress(&f, &mut [0; 7]).is_err());
}

// ---------------------------------------------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------------------------------------------

fn good_raw() -> Vec<u8> {
    frame(5, 0, &[raw_block(true, b"abcde")])
}

#[test]
fn header_refusals() {
    let mut out = [0u8; 5];
    decompress(&good_raw(), &mut out).unwrap();
    assert_eq!(&out, b"abcde");

    let mut f = good_raw();
    f[0] ^= 1;
    assert_eq!(
        decompress(&f, &mut out),
        Err(Error::Malformed("zstd: bad magic number"))
    );
    // skippable frame
    let skip = [0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0];
    assert!(decompress(&skip, &mut out).is_err());
    // reserved bit
    let mut f = good_raw();
    f[4] |= 0x08;
    assert!(decompress(&f, &mut out).is_err());
    // dictionary id (flag 1: one byte) that is non-zero
    let f = [
        0x28, 0xB5, 0x2F, 0xFD, 0xA1, 9, 5, 0, 0, 0, 0x29, 0, 0, b'a', b'b', b'c', b'd', b'e',
    ];
    assert_eq!(
        decompress(&f, &mut out),
        Err(Error::Unsupported("zstd dictionary"))
    );
    // wrong content size, both ways
    assert!(decompress(&good_raw(), &mut [0u8; 4]).is_err());
    assert!(decompress(&good_raw(), &mut [0u8; 6]).is_err());
    // a content size of 2^40 with a tiny output buffer is refused without allocating
    let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
    f.extend_from_slice(&(1u64 << 40).to_le_bytes());
    f.extend_from_slice(&block_header(true, 0, 0));
    assert!(decompress(&f, &mut out).is_err());
    // a window of 2^41 + 7 * 2^38
    let f = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xFF, 1, 0, 0];
    assert_eq!(
        decompress(&f, &mut out),
        Err(Error::TooLarge("zstd window size"))
    );
    // truncations of the header
    for cut in 0..9 {
        assert!(
            decompress(&good_raw()[..cut], &mut out).is_err(),
            "cut {cut}"
        );
    }
    // reserved block type
    let mut f = good_raw();
    f[9] |= 0b110;
    assert!(decompress(&f, &mut out).is_err());
    // a block larger than the window (single segment: window = content size)
    let f = frame(5, 0, &[raw_block(true, b"abcdef")]);
    assert!(decompress(&f, &mut out).is_err());
}

#[test]
fn sequence_section_refusals() {
    let lits = [1u8; 40];
    let seqs = [(16usize, 4u32, 3usize)];
    let seqs_ok = seqs;
    let good = rle_sequences_block(&lits, Some((16, 0, 0)), &seqs, (16, 0, 0));
    // the arithmetic: 16 literals, offset value 4 -> offset 1, 3 more bytes; then 24 trailing literals
    let total = 40 + 3;
    let ok = frame(total, 0, &[compressed_block(true, &good)]);
    let mut out = vec![0u8; total];
    // (the block above uses of_code 0, which has no extra bits: value 1 -> repeat offset 1)
    decompress(&ok, &mut out).unwrap();

    // reserved bits in the modes byte
    let mut bad = good.clone();
    let modes_at = raw_literals(&lits).len() + 1;
    bad[modes_at] |= 1;
    let f = frame(total, 0, &[compressed_block(true, &bad)]);
    assert!(decompress(&f, &mut out).is_err());
    // repeat mode with nothing to repeat
    let mut bad = good.clone();
    bad[modes_at] = 0xFC;
    bad.truncate(modes_at + 1);
    bad.push(0x01);
    let f = frame(total, 0, &[compressed_block(true, &bad)]);
    assert!(decompress(&f, &mut out).is_err());
    // more sequences than the bitstream holds: a count of 3 with a one-sequence stream
    let mut bad = good.clone();
    bad[modes_at - 1] = 3;
    let f = frame(total, 0, &[compressed_block(true, &bad)]);
    assert!(decompress(&f, &mut out).is_err());
    // the 65 535 + 0x7F00 sequence count must fail fast, not loop
    let mut bad = raw_literals(&lits);
    bad.extend_from_slice(&[255, 0xFF, 0xFF, 0x54, 0, 0, 0, 0x01]);
    let f = frame(total, 0, &[compressed_block(true, &bad)]);
    assert!(decompress(&f, &mut out).is_err());
    // an offset that reaches before the frame: of_code 5 value 32..63 -> offset >= 29 with 16 literals behind
    let seqs = [(16usize, 40u32, 3usize)];
    let far = rle_sequences_block(&lits, Some((16, 5, 0)), &seqs, (16, 5, 0));
    let f = frame(total, 0, &[compressed_block(true, &far)]);
    assert!(decompress(&f, &mut out).is_err());
    // unread bits left in the sequence bitstream (3 of them, so the sentinel moves but no byte is added or lost)
    let padded = rle_sequences_block_padded(&lits, Some((16, 0, 0)), &seqs_ok, (16, 0, 0), 3);
    let f = frame(total, 0, &[compressed_block(true, &padded)]);
    assert!(decompress(&f, &mut out).is_err());
    // output too short for the sequences
    let f = frame(total - 1, 0, &[compressed_block(true, &good)]);
    assert!(decompress(&f, &mut out[..total - 1]).is_err());
}

// ---------------------------------------------------------------------------------------------------------------
// Recorded frames from the real encoder
// ---------------------------------------------------------------------------------------------------------------

fn recorded_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle/recorded/zstd")
}

fn recorded_frames() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut v = Vec::new();
    let mut names: Vec<_> = fs::read_dir(recorded_dir())
        .expect("recorded zstd fixtures")
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| Path::new(n).extension().is_some_and(|e| e == "zst"))
        .collect();
    names.sort();
    for name in names {
        let content = name.split('.').next().unwrap();
        let frame = fs::read(recorded_dir().join(&name)).unwrap();
        let raw = fs::read(recorded_dir().join(format!("{content}.raw"))).unwrap();
        v.push((name, frame, raw));
    }
    v
}

#[test]
fn recorded_frames_decode_to_the_recorded_content() {
    let frames = recorded_frames();
    assert!(frames.len() >= 16, "fixtures are missing: {}", frames.len());
    for (name, frame, raw) in &frames {
        let mut out = vec![0u8; raw.len()];
        decompress(frame, &mut out).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(out == *raw, "{name}: content differs");
        // trailing sector padding is ignored
        let mut padded = frame.clone();
        padded.resize(frame.len().next_multiple_of(512) + 512, 0);
        decompress(&padded, &mut out).unwrap_or_else(|e| panic!("{name} padded: {e}"));
        // the wrong output size is an error either way
        let mut short = vec![0u8; raw.len() - 1];
        assert!(decompress(frame, &mut short).is_err(), "{name}: short out");
        let mut long = vec![0u8; raw.len() + 1];
        assert!(decompress(frame, &mut long).is_err(), "{name}: long out");
    }
}

#[test]
fn every_truncation_of_a_recorded_frame_is_refused() {
    for (name, frame, raw) in recorded_frames() {
        if frame.len() > 5000 {
            continue;
        }
        let mut out = vec![0u8; raw.len()];
        for cut in 0..frame.len() {
            assert!(
                decompress(&frame[..cut], &mut out).is_err(),
                "{name}: truncated to {cut} decoded"
            );
        }
    }
}

#[test]
fn a_flipped_checksum_or_content_bit_is_refused() {
    let frames = recorded_frames();
    let (name, frame, raw) = frames
        .iter()
        .find(|(n, _, _)| n == "text-20k.l3.zst")
        .unwrap();
    let mut out = vec![0u8; raw.len()];
    let mut bad = frame.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01; // the content checksum
    assert!(decompress(&bad, &mut out).is_err(), "{name}");
    // the same frame with the checksum flag cleared decodes without checking (frame header byte 4, bit 2)
    let mut nocheck = frame.clone();
    nocheck[4] &= !0x04;
    nocheck.truncate(nocheck.len() - 4);
    decompress(&nocheck, &mut out).unwrap();
    assert!(out == *raw);
}

#[test]
fn mutated_frames_never_panic() {
    let frames = recorded_frames();
    let mut rng = Rng(0xC0FF_EE00_1234_5678);
    for (name, frame, raw) in &frames {
        let mut out = vec![0u8; raw.len()];
        let mut other = vec![0u8; 777];
        let rounds = if frame.len() > 5000 { 600 } else { 3000 };
        for round in 0..rounds {
            let mut bad = frame.clone();
            match rng.below(5) {
                0 => {
                    let i = rng.below(bad.len());
                    bad[i] ^= 1 << rng.below(8);
                }
                1 => {
                    for _ in 0..=rng.below(4) {
                        let i = rng.below(bad.len());
                        bad[i] = rng.next() as u8;
                    }
                }
                2 => {
                    let i = rng.below(bad.len().min(64));
                    bad[i] = rng.next() as u8; // the frame and block headers and the start of the tables
                }
                3 => {
                    let cut = rng.below(bad.len());
                    bad.truncate(cut);
                }
                _ => {
                    let i = rng.below(bad.len());
                    let j = rng.below(bad.len());
                    bad.swap(i, j);
                }
            }
            // The result is irrelevant (a flip in a raw block may still decode); not panicking is the property.
            let _ = decompress(&bad, &mut out);
            let _ = decompress(&bad, &mut other);
            let _ = round;
            let _ = name;
        }
    }
}

#[test]
fn random_garbage_and_garbage_behind_a_valid_header_never_panic() {
    let mut rng = Rng(7);
    let mut out = vec![0u8; 4096];
    for _ in 0..3000 {
        let n = rng.below(200);
        let mut f = vec![0x28, 0xB5, 0x2F, 0xFD, 0xA0 | (rng.below(2) as u8) << 2];
        f.extend_from_slice(&4096u32.to_le_bytes());
        f.extend((0..n).map(|_| rng.next() as u8));
        let _ = decompress(&f, &mut out);
        // a compressed block header claiming the rest of the input
        if f.len() > 12 {
            let size = f.len() - 12;
            f[9..12].copy_from_slice(&block_header(true, 2, size));
            let _ = decompress(&f, &mut out);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The live oracle
// ---------------------------------------------------------------------------------------------------------------

const WSL_DISTRO: &str = "archlinux";

struct Zstd {
    prefix: Vec<String>,
    wsl: bool,
}

impl Zstd {
    fn locate() -> Option<Self> {
        let direct = Self {
            prefix: vec!["zstd".to_string()],
            wsl: false,
        };
        if direct.sh("zstd --version") {
            return Some(direct);
        }
        let wsl = Self {
            prefix: ["wsl.exe", "-d", WSL_DISTRO, "-e"]
                .map(String::from)
                .to_vec(),
            wsl: true,
        };
        wsl.sh("zstd --version").then_some(wsl)
    }

    /// Run a shell command line; true when it exited with success.
    fn sh(&self, line: &str) -> bool {
        let mut cmd;
        if self.wsl {
            cmd = Command::new(&self.prefix[0]);
            cmd.args(&self.prefix[1..]).args(["sh", "-c", line]);
        } else {
            cmd = Command::new("sh");
            cmd.args(["-c", line]);
        }
        cmd.output().is_ok_and(|o| o.status.success())
    }

    fn path(&self, p: &Path) -> String {
        let s = p.to_str().expect("UTF-8 temp path");
        if !self.wsl {
            return s.to_string();
        }
        let s = s.replace('\\', "/");
        assert!(s.as_bytes()[1] == b':', "not a drive path: {s}");
        format!("/mnt/{}{}", s[..1].to_ascii_lowercase(), &s[2..])
    }
}

fn content(kind: usize, n: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed | 1);
    let words = [
        "cluster",
        "refcount",
        "table",
        "header",
        "offset",
        "snapshot",
        "backing",
        "image",
        "virtual",
        "disk",
        "compressed",
        "zstd",
        "frame",
        "block",
        "literal",
        "sequence",
        "match",
        "state",
        "huffman",
        "window",
    ];
    let mut v = Vec::with_capacity(n + 32);
    match kind {
        0 => {
            while v.len() < n {
                v.extend_from_slice(words[rng.below(words.len())].as_bytes());
                v.push(if rng.below(10) == 0 { b'\n' } else { b' ' });
            }
        }
        1 => v.resize(n, 0),
        2 => v.extend((0..n).map(|_| rng.next() as u8)),
        3 => v.extend((0..n).map(|i| ((i % 97) * 3 + i / 4096) as u8)),
        4 => {
            // runs of random length and value, with the occasional random stretch
            while v.len() < n {
                let len = 1 + rng.below(3000);
                if rng.below(4) == 0 {
                    v.extend((0..len).map(|_| rng.next() as u8));
                } else {
                    let b = rng.next() as u8;
                    v.extend(std::iter::repeat_n(b, len));
                }
            }
        }
        _ => {
            // a skewed alphabet (few distinct bytes) so literals Huffman-code
            v.extend((0..n).map(|_| {
                let r = rng.below(100);
                if r < 60 {
                    b'a'
                } else if r < 85 {
                    b'b'
                } else if r < 95 {
                    0
                } else {
                    rng.next() as u8
                }
            }));
        }
    }
    v.truncate(n);
    v
}

#[test]
fn live_oracle_frames_up_to_two_mebibytes() {
    let Some(zstd) = Zstd::locate() else {
        eprintln!(
            "SKIPPED: live_oracle_frames_up_to_two_mebibytes: `zstd` is neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
        return;
    };
    let dir = std::env::temp_dir().join(format!("qcowkit-zstd-oracle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let sizes = [0usize, 1, 100, 4096, 131_073, 300_001, 2 * 1024 * 1024];
    let mut cases = Vec::new();
    let mut rng = Rng(2026);
    for kind in 0..6 {
        for &n in &sizes {
            // the 2 MiB size only for some kinds to bound the run time
            if n > 300_001 && (kind % 2 == 1 || kind > 3) {
                continue;
            }
            let name = format!("k{kind}-{n}");
            fs::write(dir.join(format!("{name}.in")), content(kind, n, rng.next())).unwrap();
            cases.push((kind, n, name));
        }
    }
    // One shell call compresses every input with every setting.
    let d = zstd.path(&dir);
    let script = format!(
        "w=$(mktemp -d /tmp/qcowkit-zstd.XXXXXX) && cp '{d}'/*.in $w/ && cd $w && for f in *.in; do b=${{f%.in}}; \
         case $f in *-2097152.in) lv='1 3 12';; *) lv='1 3 6 12 19';; esac; for l in $lv; do zstd -q -f -$l -o $b.l$l.zst $f || exit 1; done; \
         zstd -q -f -3 --no-check -o $b.nocheck.zst $f || exit 1; \
         zstd -q -f -9 -c < $f > $b.stdin.zst || exit 1; \
         zstd -q -f -3 --zstd=wlog=10 -o $b.wlog10.zst $f || exit 1; \
         case $f in *-2097152.in) ;; *) zstd -q -f --ultra -22 -o $b.l22.zst $f || exit 1;; esac; \
         zstd -q -f -3 --long=27 -o $b.long.zst $f || exit 1; \
         done && cp *.zst '{d}'/ && rm -rf $w"
    );
    assert!(zstd.sh(&script), "zstd failed to compress the inputs");

    let mut decoded_frames = 0usize;
    for (kind, n, name) in &cases {
        let raw = fs::read(dir.join(format!("{name}.in"))).unwrap();
        let mut frames = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                let f = p.file_name().unwrap().to_str().unwrap();
                f.starts_with(&format!("{name}."))
                    && Path::new(f).extension().is_some_and(|e| e == "zst")
            })
            .collect::<Vec<_>>();
        frames.sort();
        assert!(frames.len() >= 7, "{name}: {} frames", frames.len());
        for path in frames {
            let frame = fs::read(&path).unwrap();
            let mut out = vec![0u8; *n];
            decompress(&frame, &mut out)
                .unwrap_or_else(|e| panic!("kind {kind} size {n} {}: {e}", path.display()));
            assert!(
                out == raw,
                "kind {kind} size {n} {}: content differs",
                path.display()
            );
            decoded_frames += 1;
        }
    }
    assert!(decoded_frames > 300, "{decoded_frames}");
    eprintln!("live oracle: {decoded_frames} zstd frames decoded and compared");
    let _ = fs::remove_dir_all(&dir);
}

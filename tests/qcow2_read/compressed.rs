//! Compressed clusters (`qcow2.compressed`; `qemuspecs:qcow2@v11.1.4§11`, the compressed descriptor, and `§2`, the
//! compression type). Images are built by hand: deflate streams are assembled bit by bit (a stored block, and a fixed
//! Huffman block, `RFC 1951 §3.2.4` and `§3.2.6`) so the test does not lean on the decoder's own tables.

use qcowkit::{ByteSource, ClusterKind, Error, Header, Image, SubclusterKind};

const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;
/// 4096-byte clusters: `x = 62 - (12 - 8) = 58`, so bits 0-57 are the offset and bits 58-61 count extra sectors.
const BITS: u32 = 12;
const CS: usize = 1 << BITS;
const X: u32 = 62 - (BITS - 8);
/// Layout: cluster 0 header, 1 L1, 2 L2, data from `DATA`.
const L1: usize = CS;
const L2: usize = 2 * CS;
const DATA: usize = 3 * CS;

struct Mem(Vec<u8>);

impl ByteSource for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.0.as_slice().read_at(offset, buf)
    }
}

fn header(compression_type: u8, incompatible: u64) -> Header {
    Header {
        version: 3,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits: BITS,
        size: 16 * CS as u64,
        crypt_method: 0,
        l1_size: 1,
        l1_table_offset: L1 as u64,
        refcount_table_offset: 0,
        refcount_table_clusters: 0,
        nb_snapshots: 0,
        snapshots_offset: 0,
        incompatible_features: incompatible,
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4,
        header_length: 112,
        compression_type,
    }
}

fn put(f: &mut [u8], off: usize, v: u64) {
    f[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// The compressed descriptor for data at `host` that spans `extra` further sectors.
fn descriptor(host: u64, extra: u64) -> u64 {
    COMPRESSED | (extra << X) | host
}

/// LSB-first bit writer.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    n: u32,
}

impl Bits {
    fn put(&mut self, v: u32, count: u32) {
        for i in 0..count {
            if self.n % 8 == 0 {
                self.bytes.push(0);
            }
            *self.bytes.last_mut().unwrap() |= u8::try_from((v >> i) & 1).unwrap() << (self.n % 8);
            self.n += 1;
        }
    }
    /// A Huffman code goes in most significant bit first.
    fn code(&mut self, v: u32, count: u32) {
        for i in (0..count).rev() {
            self.put((v >> i) & 1, 1);
        }
    }
    /// Fixed literal/length code (`RFC 1951 §3.2.6¶2`).
    fn lit(&mut self, sym: u32) {
        match sym {
            0..=143 => self.code(0x30 + sym, 8),
            144..=255 => self.code(0x190 + sym - 144, 9),
            256..=279 => self.code(sym - 256, 7),
            _ => self.code(0xc0 + sym - 280, 8),
        }
    }
}

/// A raw deflate stream of one stored block holding `data`.
fn stored(data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap();
    let mut v = vec![1];
    v.extend_from_slice(&len.to_le_bytes());
    v.extend_from_slice(&(!len).to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// `RFC 1951 §3.2.5¶2`: (symbol, extra bits, base) of the length codes 257-285, enough to spell any length 3-258.
fn length_code(len: u32) -> (u32, u32, u32) {
    const BASE: [u32; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    let k = BASE.iter().rposition(|&b| b <= len).unwrap();
    (257 + u32::try_from(k).unwrap(), EXTRA[k], len - BASE[k])
}

/// A fixed-Huffman stream for `count` copies of `byte`: one literal, then matches at distance 1.
fn run_of(byte: u8, count: usize) -> Vec<u8> {
    let mut w = Bits::default();
    w.put(1, 1);
    w.put(1, 2);
    w.lit(u32::from(byte));
    let mut left = count - 1;
    while left > 0 {
        let n = u32::try_from(left.min(258)).unwrap();
        assert!(n >= 3, "choose a count that leaves no tail of 1 or 2");
        let (sym, extra, value) = length_code(n);
        w.lit(sym);
        w.put(value, extra);
        w.code(0, 5); // distance symbol 0: distance 1
        left -= n as usize;
    }
    w.lit(256);
    w.bytes
}

/// An image whose L2 entries are `entries` (index, descriptor) and whose bytes from `DATA` are `tail`.
fn image_bytes(entries: &[(usize, u64)], tail: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; DATA];
    put(&mut f, L1, COPIED | L2 as u64);
    for &(i, e) in entries {
        put(&mut f, L2 + 8 * i, e);
    }
    f.extend_from_slice(tail);
    f
}

fn open(f: Vec<u8>) -> Image<Mem> {
    Image::from_parts(Mem(f), header(0, 0))
}

fn read(img: &Image<Mem>, at: u64, n: usize) -> Result<Vec<u8>, Error> {
    let mut b = vec![0x5au8; n];
    img.read_at(at, &mut b).map(|()| b)
}

/// 4096 distinct-looking bytes.
fn pattern() -> Vec<u8> {
    (0..CS)
        .map(|i| u8::try_from((i * 7 + i / 256) % 256).unwrap())
        .collect()
}

#[test]
fn a_stored_deflate_cluster_reads_back() {
    let s = stored(&pattern());
    assert_eq!(s.len(), CS + 5);
    // Data at DATA + 37 (not aligned to a sector), through the end of the sector that holds its last byte.
    let host = (DATA + 37) as u64;
    let end = (host + s.len() as u64).div_ceil(512) * 512;
    let extra = (end - (host & !511)) / 512 - 1;
    let mut tail = vec![0u8; 37];
    tail.extend_from_slice(&s);
    let img = open(image_bytes(&[(1, descriptor(host, extra))], &tail));
    // §11: the data may span up to the end of the last sector counted from the sector holding the offset.
    assert_eq!(
        img.map_cluster(CS as u64),
        Ok(ClusterKind::Compressed {
            host_offset: host,
            size: end - host
        })
    );
    assert_eq!(
        img.map_subcluster(CS as u64 + 5),
        Ok(SubclusterKind::Compressed {
            host_offset: host,
            size: end - host
        })
    );
    assert_eq!(read(&img, CS as u64, CS).unwrap(), pattern());
    // Unaligned reads inside the cluster, and across into the unallocated cluster after it.
    assert_eq!(
        read(&img, CS as u64 + 100, 300).unwrap(),
        pattern()[100..400]
    );
    let across = read(&img, 2 * CS as u64 - 10, 20).unwrap();
    assert_eq!(&across[..10], &pattern()[CS - 10..]);
    assert_eq!(&across[10..], &[0u8; 10]);
}

#[test]
fn a_fixed_huffman_cluster_reads_back() {
    // 1 literal + 15 matches of 258 + a match of 225 = 4096 bytes in a few dozen bytes.
    let s = run_of(0xc3, CS);
    assert!(s.len() < 100, "{}", s.len());
    let img = open(image_bytes(&[(0, descriptor(DATA as u64, 0))], &s));
    assert_eq!(read(&img, 0, CS).unwrap(), vec![0xc3u8; CS]);
}

#[test]
fn compressed_neighbours_share_a_sector() {
    // §11: "Another compressed cluster may map to the tail of the final sector used by this compressed cluster."
    let a = run_of(0x11, CS);
    let b = run_of(0x22, CS);
    let mut tail = a.clone();
    let second = DATA + a.len();
    tail.extend_from_slice(&b);
    let img = open(image_bytes(
        &[
            (0, descriptor(DATA as u64, 0)),
            (3, descriptor(second as u64, 0)),
        ],
        &tail,
    ));
    assert_eq!(read(&img, 0, CS).unwrap(), vec![0x11u8; CS]);
    assert_eq!(read(&img, 3 * CS as u64, CS).unwrap(), vec![0x22u8; CS]);
    // One read over both, with a gap of unallocated clusters between.
    let all = read(&img, 0, 4 * CS).unwrap();
    assert_eq!(&all[..CS], &vec![0x11u8; CS][..]);
    assert!(all[CS..3 * CS].iter().all(|&x| x == 0));
    assert_eq!(&all[3 * CS..], &vec![0x22u8; CS][..]);
}

#[test]
fn a_small_read_decodes_the_cluster_it_is_in() {
    let s = stored(&pattern());
    let img = open(image_bytes(&[(2, descriptor(DATA as u64, 8))], &s));
    for at in [0usize, 1, 511, 512, 4000, 4095] {
        assert_eq!(
            read(&img, 2 * CS as u64 + at as u64, 1).unwrap(),
            [pattern()[at]]
        );
    }
}

#[test]
fn the_last_sector_count_bounds_how_much_is_read() {
    // A stored cluster needs 4101 bytes. A descriptor that claims only 4 sectors (2048 bytes) hides the end of the
    // stream from the decoder, which then reports it cut short rather than reading beyond the descriptor.
    let s = stored(&pattern());
    let img = open(image_bytes(&[(0, descriptor(DATA as u64, 3))], &s));
    assert!(matches!(read(&img, 0, CS), Err(Error::Malformed(_))));
    // With enough sectors it reads (9 sectors hold 4101 bytes).
    let img = open(image_bytes(&[(0, descriptor(DATA as u64, 8))], &s));
    assert_eq!(read(&img, 0, CS).unwrap(), pattern());
}

#[test]
fn a_bad_stream_is_an_error_not_wrong_data() {
    // A stream that ends one byte short of the cluster.
    let s = run_of(0x33, CS - 1);
    let img = open(image_bytes(&[(0, descriptor(DATA as u64, 0))], &s));
    assert!(matches!(read(&img, 0, CS), Err(Error::Malformed(_))));
    // One byte long.
    let s = run_of(0x33, CS + 1);
    let img = open(image_bytes(&[(0, descriptor(DATA as u64, 0))], &s));
    assert!(matches!(read(&img, 0, CS), Err(Error::Malformed(_))));
    // Garbage (reserved block type 3).
    let img = open(image_bytes(
        &[(0, descriptor(DATA as u64, 0))],
        &[0xff; 512],
    ));
    assert!(matches!(read(&img, 0, CS), Err(Error::Malformed(_))));
    // A zlib header in front of the stream is not part of the format (§2: "do not have zlib headers").
    let mut z = vec![0x78, 0x9c];
    z.extend_from_slice(&run_of(0x33, CS));
    let img = open(image_bytes(&[(0, descriptor(DATA as u64, 0))], &z));
    assert!(read(&img, 0, CS).is_err());
    // Other clusters are not harmed by the bad one.
    let mut f = image_bytes(&[(0, descriptor(DATA as u64, 0)), (1, 0)], &[0xff; 512]);
    f.resize(DATA + 512, 0);
    let img = open(f);
    assert_eq!(read(&img, CS as u64, CS).unwrap(), vec![0u8; CS]);
}

#[test]
fn descriptor_offsets_are_checked() {
    // The data must start inside the file.
    let img = open(image_bytes(&[(0, descriptor(1 << 40, 0))], &[0; 16]));
    assert!(matches!(img.map_cluster(0), Err(Error::Malformed(_))));
    assert!(read(&img, 0, 1).is_err());
    let at_end = (DATA + 16) as u64;
    let img = open(image_bytes(&[(0, descriptor(at_end, 0))], &[0; 16]));
    assert!(matches!(img.map_cluster(0), Err(Error::Malformed(_))));
    // The last byte of the file is inside; the stream is cut short at the end of the file and fails to decode.
    let img = open(image_bytes(&[(0, descriptor(at_end - 1, 5))], &[0; 16]));
    assert!(matches!(read(&img, 0, 1), Err(Error::Malformed(_))));
}

#[test]
fn bit_63_does_not_change_the_reading() {
    let s = run_of(7, CS);
    let img = open(image_bytes(&[(0, COPIED | descriptor(DATA as u64, 0))], &s));
    assert_eq!(read(&img, 0, CS).unwrap(), vec![7u8; CS]);
}

#[test]
fn offset_bits_above_55_are_malformed() {
    // cluster_bits 9: x = 61, so bits 56-60 sit in the offset field and must be 0 (§11); bit 61 is the sector count.
    let mut f = vec![0u8; 5 * 512];
    put(&mut f, 512, COPIED | 1024);
    let h = |bits| Header {
        cluster_bits: bits,
        l1_table_offset: 512,
        ..header(0, 0)
    };
    for bit in 56..61 {
        let mut g = f.clone();
        put(&mut g, 1024, COMPRESSED | (1 << bit) | 0x600);
        let img = Image::from_parts(Mem(g), h(9));
        // The offset would also point outside the source; the message says it was the bit that was refused.
        assert!(
            matches!(img.map_cluster(0), Err(Error::Malformed(m)) if m.contains("above 55")),
            "bit {bit}: {:?}",
            img.map_cluster(0)
        );
    }
    // Bit 61 counts a sector: allowed.
    put(&mut f, 1024, COMPRESSED | (1 << 61) | 0x600);
    let img = Image::from_parts(Mem(f), h(9));
    assert_eq!(
        img.map_cluster(0),
        Ok(ClusterKind::Compressed {
            host_offset: 0x600,
            size: 1024
        })
    );
}

#[test]
fn the_sector_field_width_follows_cluster_bits() {
    // For cluster_bits 16 (x = 54) the count is 8 bits wide: bits 54-61.
    let cb = 16u32;
    let x = 62 - (cb - 8);
    let cs = 1usize << cb;
    let mut f = vec![0u8; 4 * cs];
    put(&mut f, cs, COPIED | (2 * cs) as u64);
    let host = 3 * cs as u64 + 100;
    put(&mut f, 2 * cs, COMPRESSED | (255u64 << x) | host);
    let h = Header {
        cluster_bits: cb,
        l1_table_offset: cs as u64,
        ..header(0, 0)
    };
    let img = Image::from_parts(Mem(f), h);
    // 256 sectors counted from the sector that holds the offset: 256 * 512 - 100 bytes.
    assert_eq!(
        img.map_cluster(0),
        Ok(ClusterKind::Compressed {
            host_offset: host,
            size: 256 * 512 - 100
        })
    );
}

#[test]
fn zstd_images_do_not_decode_deflate() {
    // compression_type 1 sends the cluster to the zstd decoder; a deflate stream is not a zstd frame, so the read
    // fails whatever the state of the zstd decoder (a stub that is unsupported, or a real one that finds no frame).
    let s = run_of(1, CS);
    let f = image_bytes(&[(0, descriptor(DATA as u64, 0))], &s);
    let img = Image::from_parts(Mem(f), header(1, 1 << 3));
    assert!(read(&img, 0, CS).is_err());
    // An unknown type (a header that was not validated) is refused too.
    let f = image_bytes(&[(0, descriptor(DATA as u64, 0))], &s);
    let img = Image::from_parts(Mem(f), header(9, 1 << 3));
    assert!(matches!(read(&img, 0, CS), Err(Error::Unsupported(_))));
}

#[test]
fn a_huge_cluster_size_does_not_allocate() {
    // A header that was not validated may say cluster_bits 40, or 22 (a 4 MiB cluster, past the crate's 2 MiB cap);
    // the decompression buffers are sized from it, so a compressed descriptor is refused before any allocation.
    let h = Header {
        cluster_bits: 40,
        ..header(0, 0)
    };
    let mut f = vec![0u8; 4 * CS];
    put(&mut f, L1, COPIED | L2 as u64);
    let img = Image::from_parts(Mem(f), h);
    assert!(img.map_cluster(0).is_err());
    let cs = 1usize << 22;
    let mut f = vec![0u8; 2 * cs + CS];
    put(&mut f, L1, COPIED | cs as u64);
    put(&mut f, cs, descriptor(0x1000, 0));
    let h = Header {
        cluster_bits: 22,
        ..header(0, 0)
    };
    let img = Image::from_parts(Mem(f), h);
    assert!(matches!(img.map_cluster(0), Err(Error::TooLarge(_))));
    assert!(matches!(read(&img, 0, 1), Err(Error::TooLarge(_))));
}

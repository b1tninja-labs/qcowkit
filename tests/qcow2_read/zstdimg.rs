//! `qcow2.compressed-zstd` row, hostile whole images: a version 3 image opened with `Image::open` whose header says
//! `compression_type` 1 (`qemuspecs:qcow2@v11.1.4§2`) and whose one compressed cluster holds a hand-built Zstandard
//! frame (`RFC 8878 §3.1.1`, the frame; the frames here use only Raw blocks, `§3.1.1.2.2`). Every damaged frame must
//! come back as an `Error`, never a panic and never an allocation sized from the frame.

use qcowkit::{Error, Image};

const CS: usize = 4096;
const L1: usize = CS;
const L2: usize = 2 * CS;
const DATA: usize = 3 * CS;
/// 4096-byte clusters: bits 58-61 of a compressed descriptor count extra sectors.
const X: u32 = 62 - (12 - 8);

fn put(f: &mut [u8], at: usize, v: &[u8]) {
    f[at..at + v.len()].copy_from_slice(v);
}

fn content() -> Vec<u8> {
    (0..CS)
        .map(|i| u8::try_from((i * 31 + i / 7) % 251).unwrap())
        .collect()
}

/// A version 3 image with 4 KiB clusters and `compression_type` 1; guest cluster 0 is compressed, its data at `DATA`
/// spanning `extra` further sectors, and `tail` is the file from `DATA` on.
fn image(extra: u64, tail: &[u8]) -> Vec<u8> {
    image_at(0, extra, tail)
}

/// As [`image`], with the data at `DATA + off` (so not sector aligned) and `tail` starting there.
fn image_at(off: usize, extra: u64, tail: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; DATA];
    put(&mut f, 0, b"QFI\xfb");
    put(&mut f, 4, &3u32.to_be_bytes());
    put(&mut f, 20, &12u32.to_be_bytes());
    put(&mut f, 24, &(16 * CS as u64).to_be_bytes());
    put(&mut f, 36, &1u32.to_be_bytes());
    put(&mut f, 40, &(L1 as u64).to_be_bytes());
    put(&mut f, 72, &(1u64 << 3).to_be_bytes()); // incompatible: compression type
    put(&mut f, 96, &4u32.to_be_bytes());
    put(&mut f, 100, &112u32.to_be_bytes());
    f[104] = 1;
    put(&mut f, L1, &((1u64 << 63) | L2 as u64).to_be_bytes());
    let entry = (1u64 << 62) | (extra << X) | (DATA + off) as u64;
    put(&mut f, L2, &entry.to_be_bytes());
    f.resize(DATA + off, 0);
    f.extend_from_slice(tail);
    f
}

/// Options for [`frame`].
struct Frame {
    /// The frame header descriptor byte (`RFC 8878 §3.1.1.1.1`) and the bytes that follow it up to the first block.
    header: Vec<u8>,
    /// The raw block's payload; its header is made from the length.
    payload: Vec<u8>,
    trailer: Vec<u8>,
}

impl Frame {
    /// Single segment, 2-byte `Frame_Content_Size` of `size`, no checksum, no dictionary.
    fn single(size: usize, payload: Vec<u8>) -> Self {
        let mut header = vec![0x60];
        header.extend_from_slice(&u16::try_from(size - 256).unwrap().to_le_bytes());
        Self {
            header,
            payload,
            trailer: Vec::new(),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut v = 0xFD2F_B528u32.to_le_bytes().to_vec();
        v.extend_from_slice(&self.header);
        // Block_Header: Last_Block 1, Block_Type Raw (0), Block_Size in bits 3 and up.
        let bh = 1u32 | (u32::try_from(self.payload.len()).unwrap() << 3);
        v.extend_from_slice(&bh.to_le_bytes()[..3]);
        v.extend_from_slice(&self.payload);
        v.extend_from_slice(&self.trailer);
        v
    }
}

fn open(f: &[u8]) -> Image<&[u8]> {
    Image::open(f).expect("the hostile part is the cluster, not the header")
}

fn read_cluster(f: &[u8]) -> Result<Vec<u8>, Error> {
    let mut b = vec![0x5au8; CS];
    open(f).read_at(0, &mut b).map(|()| b)
}

#[test]
fn a_well_formed_raw_block_frame_reads_back() {
    // The control: the same builder, undamaged. Without it every error below could be the builder's fault.
    let f = Frame::single(CS, content()).bytes();
    let img = image(((f.len() - 1) / 512) as u64, &f);
    assert_eq!(open(&img).header().compression_type, 1);
    assert_eq!(read_cluster(&img).unwrap(), content());
    // Zero padding after the frame, as qemu leaves in the sector (`§11`), is not part of it.
    let mut padded = f.clone();
    padded.resize(f.len().div_ceil(512) * 512 + 512, 0);
    let img = image(((padded.len() - 1) / 512) as u64, &padded);
    assert_eq!(read_cluster(&img).unwrap(), content());
}

#[test]
fn a_frame_cut_short_is_an_error_at_every_length() {
    let f = Frame::single(CS, content()).bytes();
    for len in 0..f.len() {
        // The file ends inside the frame, the descriptor claims the sectors the whole frame needs.
        let img = image(((f.len() - 1) / 512) as u64, &f[..len]);
        if len == 0 {
            // A descriptor pointing at the end of the file is refused when the cluster is mapped.
            assert!(read_cluster(&img).is_err(), "len 0");
        } else {
            assert!(
                matches!(read_cluster(&img), Err(Error::Malformed(_))),
                "cut at {len}"
            );
        }
    }
}

#[test]
fn a_descriptor_that_hides_the_end_of_the_frame_is_an_error() {
    // The frame is 4106 bytes; one sector (512 bytes) of descriptor leaves the decoder a frame cut short.
    let f = Frame::single(CS, content()).bytes();
    let img = image(0, &f);
    assert!(matches!(read_cluster(&img), Err(Error::Malformed(_))));
}

#[test]
fn the_span_counts_from_the_sector_that_holds_the_offset() {
    // `§11`: the data ends at the end of the last counted sector, counted from the sector holding the offset. The frame
    // is 4106 bytes and starts 511 bytes into a sector: 9 sectors (extra 8) give 9 * 512 - 511 = 4097 bytes, one short
    // of the frame; 10 sectors give 4609. A reader that counted from the offset itself would take 4608 for the first.
    let f = Frame::single(CS, content()).bytes();
    assert_eq!(f.len(), 4106);
    assert!(matches!(
        read_cluster(&image_at(511, 8, &f)),
        Err(Error::Malformed(_))
    ));
    assert_eq!(read_cluster(&image_at(511, 9, &f)).unwrap(), content());
    // And the frame at a sector boundary fits in 9 sectors exactly as it does in the aligned case.
    assert_eq!(read_cluster(&image_at(0, 8, &f)).unwrap(), content());
}

#[test]
fn a_frame_that_decodes_to_the_wrong_size_is_an_error() {
    for size in [CS - 1, CS + 1, 1, 0x1_0000, 3 * CS] {
        // Declared size and block agree with each other but not with the cluster.
        let payload = vec![7u8; size];
        let mut frame = Frame::single(CS, payload.clone());
        if size >= 256 {
            frame = Frame::single(size, payload);
        } else {
            // No room for a 2-byte size below 256: a 1-byte single-segment size.
            frame.header = vec![0x20, u8::try_from(size).unwrap()];
        }
        let f = frame.bytes();
        let img = image(((f.len() - 1) / 512) as u64, &f);
        assert!(
            matches!(read_cluster(&img), Err(Error::Malformed(_))),
            "declared and decoded {size}"
        );
    }
    // A declared size of one cluster over a block of another.
    for size in [CS - 1, CS + 1, 100] {
        let f = Frame::single(CS, vec![9u8; size]).bytes();
        let img = image(((f.len() - 1) / 512) as u64, &f);
        assert!(read_cluster(&img).is_err(), "block of {size}");
    }
    // No declared size (window descriptor 0x00, a 1 KiB window) and a block of the wrong length.
    for size in [CS - 1, CS + 1] {
        let frame = Frame {
            header: vec![0x00, 0x50],
            payload: vec![3u8; size],
            trailer: Vec::new(),
        };
        let f = frame.bytes();
        let img = image(((f.len() - 1) / 512) as u64, &f);
        assert!(read_cluster(&img).is_err(), "undeclared, block of {size}");
    }
}

#[test]
fn a_declared_size_that_disagrees_with_the_cluster_is_an_error() {
    // The block holds exactly one cluster of data, but Frame_Content_Size says something else (`RFC 8878 §3.1.1.1.4`):
    // the frame contradicts itself, and the reader does not pick one of the two numbers.
    for declared in [CS - 1, CS + 1, 256, 2 * CS, 65_791] {
        let f = Frame::single(declared, content()).bytes();
        let img = image(((f.len() - 1) / 512) as u64, &f);
        assert!(
            matches!(read_cluster(&img), Err(Error::Malformed(_))),
            "declared {declared}"
        );
    }
}

#[test]
fn a_dictionary_id_is_refused() {
    // Dictionary_ID_flag 1 (a 1-byte id) with a nonzero id: the cluster cannot be decoded without the dictionary.
    for (flag, id) in [(1u8, vec![1u8]), (2, vec![1, 0]), (3, vec![1, 0, 0, 0])] {
        let mut header = vec![0x60 | flag];
        header.extend_from_slice(&id);
        header.extend_from_slice(&u16::try_from(CS - 256).unwrap().to_le_bytes());
        let f = Frame {
            header,
            payload: content(),
            trailer: Vec::new(),
        }
        .bytes();
        let img = image(((f.len() - 1) / 512) as u64, &f);
        assert!(
            matches!(read_cluster(&img), Err(Error::Unsupported(_))),
            "flag {flag}"
        );
    }
}

#[test]
fn a_frame_declaring_a_huge_size_is_an_error_without_allocating() {
    // Frame_Content_Size of 8 bytes: 2^40, 2^63 and u64::MAX, all single segment (so also the window).
    for size in [1u64 << 40, 1 << 63, u64::MAX] {
        let mut header = vec![0xe0];
        header.extend_from_slice(&size.to_le_bytes());
        let f = Frame {
            header,
            payload: content(),
            trailer: Vec::new(),
        }
        .bytes();
        let img = image(((f.len() - 1) / 512) as u64, &f);
        assert!(read_cluster(&img).is_err(), "declared {size}");
    }
    // Four-byte size of 4 GiB - 1.
    let mut header = vec![0xa0];
    header.extend_from_slice(&u32::MAX.to_le_bytes());
    let f = Frame {
        header,
        payload: content(),
        trailer: Vec::new(),
    }
    .bytes();
    assert!(read_cluster(&image(8, &f)).is_err());
    // A window descriptor of exponent 31 and mantissa 7 (a window of about 2 TiB), no declared size.
    let f = Frame {
        header: vec![0x00, 0xff],
        payload: content(),
        trailer: Vec::new(),
    }
    .bytes();
    assert!(matches!(
        read_cluster(&image(8, &f)),
        Err(Error::TooLarge(_) | Error::Malformed(_))
    ));
}

#[test]
fn a_bad_checksum_a_bad_magic_and_a_bad_block_are_errors() {
    // Content_Checksum_flag set, with four bytes that are not the low 32 bits of the XXH64 of the content.
    let mut f = Frame::single(CS, content());
    f.header[0] |= 0x04;
    f.trailer = vec![0xde, 0xad, 0xbe, 0xef];
    let bytes = f.bytes();
    assert!(matches!(
        read_cluster(&image(8, &bytes)),
        Err(Error::Malformed(_))
    ));
    // The checksum flag with no checksum bytes at all.
    let mut f = Frame::single(CS, content());
    f.header[0] |= 0x04;
    assert!(read_cluster(&image(8, &f.bytes())).is_err());
    // A skippable frame (`§3.1.2`) where a data frame must be, a deflate stream, zeros and 0xff.
    for junk in [
        {
            let mut v = 0x184D_2A50u32.to_le_bytes().to_vec();
            v.extend_from_slice(&4u32.to_le_bytes());
            v.extend_from_slice(&[0; 4]);
            v
        },
        vec![0x78, 0x9c, 3, 0],
        vec![0; 600],
        vec![0xff; 600],
        0xFD2F_B528u32.to_le_bytes().to_vec(),
        Vec::new(),
    ] {
        assert!(read_cluster(&image(1, &junk)).is_err(), "{junk:02x?}");
    }
    // The reserved Block_Type 3, and a Compressed block (type 2) of garbage.
    for ty in [3u32, 2] {
        let mut v = 0xFD2F_B528u32.to_le_bytes().to_vec();
        v.extend_from_slice(&[0x60, 0, 0x0f]);
        let bh = 1 | (ty << 1) | (64 << 3);
        v.extend_from_slice(&bh.to_le_bytes()[..3]);
        v.extend_from_slice(&[0xa5; 64]);
        assert!(
            matches!(read_cluster(&image(1, &v)), Err(Error::Malformed(_))),
            "block type {ty}"
        );
    }
    // Reserved bit of the frame header descriptor.
    let mut f = Frame::single(CS, content());
    f.header[0] |= 0x08;
    assert!(read_cluster(&image(8, &f.bytes())).is_err());
}

#[test]
fn flipping_any_byte_of_the_frame_never_panics() {
    let f = Frame::single(CS, content()).bytes();
    let extra = ((f.len() - 1) / 512) as u64;
    for at in 0..f.len().min(64) {
        for bit in 0..8 {
            let mut g = f.clone();
            g[at] ^= 1 << bit;
            // Flips in the payload read as other bytes (a raw block has no check); the rest must be an error or
            // the same size of data. Either way, no panic.
            if let Ok(b) = read_cluster(&image(extra, &g)) {
                assert_eq!(b.len(), CS);
            }
        }
    }
}

#[test]
fn a_bad_zstd_cluster_does_not_spoil_its_neighbours() {
    // Guest cluster 1 is a standard cluster holding known bytes; cluster 0 is a bad frame.
    let mut img = image(1, &[0xff; 700]);
    let host = img.len().div_ceil(CS) * CS;
    img.resize(host + CS, 0x42);
    put(
        &mut img,
        L2 + 8,
        &((1u64 << 63) | host as u64).to_be_bytes(),
    );
    let image = open(&img);
    let mut b = vec![0u8; CS];
    assert!(image.read_at(0, &mut b).is_err());
    image.read_at(CS as u64, &mut b).unwrap();
    assert!(b.iter().all(|&x| x == 0x42));
}

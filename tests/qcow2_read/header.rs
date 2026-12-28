//! The fixed header (`qcow2.read`; spec lines 14-246 of `qcow2.rst`). Offsets below are the spec's byte offsets.

use qcowkit::{ByteSource, Error, Header};

const V3_4K: &[u8] = include_bytes!("../oracle/recorded/v3-4k.qcow2");

/// First 112 bytes of `v2.qcow2` rebuilt by `tests/oracle/make.sh` (qemu-img 11.1.4, `compat=0.10`); the rest of
/// the image is not needed by the header parser. The first 72 bytes are the header; the remainder is zero.
#[rustfmt::skip]
const V2_HEAD: [u8; 112] = {
    let mut b = [0u8; 112];
    let head: [u8; 72] = [
        0x51, 0x46, 0x49, 0xfb, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 4, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0,
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut i = 0;
    while i < 72 {
        b[i] = head[i];
        i += 1;
    }
    b
};

/// First 112 bytes of `overlay.qcow2` (`compat=1.1`, backing file `v3.qcow2`, 8 bytes at offset 0x210).
#[rustfmt::skip]
const OVERLAY_HEAD: [u8; 112] = [
    0x51, 0x46, 0x49, 0xfb, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0x02, 0x10,
    0, 0, 0, 8, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 4, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0,
    0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 4, 0, 0, 0, 0x70, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// A valid version 3 header of 112 bytes: 64 KiB clusters, one L1 entry, `header_length` 112.
fn v3() -> [u8; 112] {
    let mut b = [0u8; 112];
    b[0..4].copy_from_slice(b"QFI\xfb");
    put32(&mut b, 4, 3);
    put32(&mut b, 20, 16); // cluster_bits
    put64(&mut b, 24, 1 << 20); // size
    put32(&mut b, 36, 1); // l1_size
    put64(&mut b, 40, 0x3_0000); // l1_table_offset
    put64(&mut b, 48, 0x1_0000); // refcount_table_offset
    put32(&mut b, 56, 1); // refcount_table_clusters
    put32(&mut b, 96, 4); // refcount_order
    put32(&mut b, 100, 112); // header_length
    b
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

fn parse(b: &[u8]) -> Result<Header, Error> {
    Header::parse(b)
}

#[test]
fn header_fields_by_hand() {
    let mut b = v3();
    put32(&mut b, 16, 7); // backing_file_size (ignored: no backing file)
    put64(&mut b, 8, 0x200); // backing_file_offset
    put64(&mut b, 64, 0x5_0000); // snapshots_offset (no snapshots)
    put64(&mut b, 72, 1); // incompatible: dirty
    put64(&mut b, 80, 1); // compatible: lazy refcounts
    put64(&mut b, 88, 3); // autoclear: unknown to the reader, ignorable
    put32(&mut b, 96, 5);
    let h = parse(&b).unwrap();
    assert_eq!(h.version, 3);
    assert_eq!(h.backing_file_offset, 0x200);
    assert_eq!(h.backing_file_size, 7);
    assert_eq!(h.cluster_bits, 16);
    assert_eq!(h.cluster_size(), 65536);
    assert_eq!(h.size, 1 << 20);
    assert_eq!(h.crypt_method, 0);
    assert_eq!(h.l1_size, 1);
    assert_eq!(h.l1_table_offset, 0x3_0000);
    assert_eq!(h.refcount_table_offset, 0x1_0000);
    assert_eq!(h.refcount_table_clusters, 1);
    assert_eq!(h.nb_snapshots, 0);
    assert_eq!(h.snapshots_offset, 0x5_0000);
    assert_eq!(h.incompatible_features, 1);
    assert_eq!(h.compatible_features, 1);
    assert_eq!(h.autoclear_features, 3);
    assert_eq!(h.refcount_order, 5);
    assert_eq!(h.header_length, 112);
    assert_eq!(h.compression_type, 0);
}

#[test]
fn real_v3_image_matches_the_oracle() {
    // tests/oracle/recorded/v3-4k.info.json: cluster-size 4096, virtual-size 262144, refcount-bits 16, zlib.
    let h = parse(V3_4K).unwrap();
    assert_eq!(h.version, 3);
    assert_eq!(h.cluster_bits, 12);
    assert_eq!(h.cluster_size(), 4096);
    assert_eq!(h.size, 262_144);
    assert_eq!(h.refcount_order, 4);
    assert_eq!(h.header_length, 112);
    assert_eq!(h.compression_type, 0);
    assert_eq!(h.l1_size, 1);
    assert_eq!(h.l1_table_offset, 0x3000);
    assert_eq!(h.refcount_table_offset, 0x1000);
    assert_eq!(h.refcount_table_clusters, 1);
    assert_eq!(h.backing_file_offset, 0);
    assert_eq!(h.nb_snapshots, 0);
    assert_eq!(h.incompatible_features, 0);
}

#[test]
fn real_v2_header_defaults_the_v3_fields() {
    // Only 72 bytes are given: a version 2 header is exactly that long.
    let h = parse(&V2_HEAD[..72]).unwrap();
    assert_eq!(h.version, 2);
    assert_eq!(h.cluster_bits, 16);
    assert_eq!(h.size, 262_144);
    assert_eq!(h.l1_size, 1);
    assert_eq!(h.l1_table_offset, 0x3_0000);
    assert_eq!(h.refcount_table_offset, 0x1_0000);
    assert_eq!(h.refcount_order, 4);
    assert_eq!(h.header_length, 72);
    assert_eq!(h.incompatible_features, 0);
    assert_eq!(h.compatible_features, 0);
    assert_eq!(h.autoclear_features, 0);
    assert_eq!(h.compression_type, 0);
}

#[test]
fn v2_ignores_bytes_past_72() {
    // The bytes after 72 belong to a v2 image's later structures, not to the header.
    let mut b = V2_HEAD;
    put64(&mut b, 72, u64::MAX);
    put32(&mut b, 96, 99);
    put32(&mut b, 100, 3);
    b[104] = 9;
    let h = parse(&b).unwrap();
    assert_eq!(
        (h.refcount_order, h.header_length, h.incompatible_features),
        (4, 72, 0)
    );
    assert_eq!(h.compression_type, 0);
}

#[test]
fn backing_file_is_reported() {
    let h = parse(&OVERLAY_HEAD).unwrap();
    assert_eq!(h.backing_file_offset, 0x210);
    assert_eq!(h.backing_file_size, 8);
}

#[test]
fn bad_magic() {
    let mut b = v3();
    b[3] = 0xfc;
    assert_eq!(parse(&b), Err(Error::BadMagic));
    assert_eq!(parse(&[0u8; 112]), Err(Error::BadMagic));
}

#[test]
fn versions_other_than_2_and_3() {
    for v in [0, 1, 4, 0x0300_0000, u32::MAX] {
        let mut b = v3();
        put32(&mut b, 4, v);
        assert_eq!(parse(&b), Err(Error::UnsupportedVersion(v)));
    }
}

#[test]
fn v3_header_length_bounds() {
    for (len, ok) in [
        (0, false),
        (72, false),
        (96, false),
        (103, false),
        (104, true),
        (105, false),
        (108, false),
        (112, true),
        (120, true),
    ] {
        let mut b = v3();
        put32(&mut b, 100, len);
        let r = parse(&b);
        assert_eq!(r.is_ok(), ok, "header_length {len}: {r:?}");
        if !ok {
            assert!(matches!(r, Err(Error::Malformed(_))), "{len}: {r:?}");
        }
    }
    // A huge header_length is not an allocation and does not demand the source be that long.
    let mut b = v3();
    put32(&mut b, 100, 0xffff_fff8);
    assert_eq!(parse(&b).unwrap().header_length, 0xffff_fff8);
}

#[test]
fn compression_type_read_only_past_offset_104() {
    // header_length 104: byte 104 is not part of the header and is not read, even if it is present and nonzero.
    let mut b = v3();
    put32(&mut b, 100, 104);
    b[104] = 1;
    assert_eq!(parse(&b).unwrap().compression_type, 0);
    // A 104-byte source suffices for header_length 104.
    assert!(parse(&b[..104]).is_ok());
    // header_length 112: byte 104 is read; without the incompatible bit a nonzero value is malformed (lines 224-227).
    put32(&mut b, 100, 112);
    b[104] = 0;
    assert_eq!(parse(&b).unwrap().compression_type, 0);
    b[104] = 1;
    assert!(matches!(parse(&b), Err(Error::Malformed(_))));
    // The source must hold byte 104 when header_length exceeds 104.
    let short = &v3()[..104];
    assert!(matches!(
        parse(short),
        Err(Error::OutOfRange {
            offset: 104,
            len: 1
        })
    ));
}

/// A version 3 header with the compression type bit (incompatible bit 3) set, `header_length` 112 and `ct` at offset 104.
fn with_compression_type(ct: u8) -> [u8; 112] {
    let mut b = v3();
    put64(&mut b, 72, 1 << 3);
    put32(&mut b, 100, 112);
    b[104] = ct;
    b
}

#[test]
fn compression_type_bit_accepts_zstd() {
    // `qemuspecs:qcow2@v11.1.4§2`: with the bit set the field must be present and non-zero; 1 is zstd.
    let h = parse(&with_compression_type(1)).unwrap();
    assert_eq!(h.compression_type, 1);
    assert_eq!(h.incompatible_features, 1 << 3);
}

#[test]
fn compression_type_bit_needs_a_nonzero_field() {
    // Bit set, field zero.
    assert!(matches!(
        parse(&with_compression_type(0)),
        Err(Error::Malformed(m)) if m.contains("compression_type")
    ));
    // Bit set, field absent (header_length 104).
    let mut b = with_compression_type(1);
    put32(&mut b, 100, 104);
    assert!(matches!(parse(&b[..104]), Err(Error::Malformed(_))));
}

#[test]
fn unknown_compression_types_are_unsupported() {
    for ct in [2u8, 3, 0x80, 0xff] {
        assert!(
            matches!(parse(&with_compression_type(ct)), Err(Error::Unsupported(m)) if m.contains("compression_type")),
            "type {ct}"
        );
    }
}

/// Bit 2 is read now (`qcow2.data-file`): the header parses and says so; `Image::open` is what refuses.
#[test]
fn external_data_file_bit_parses() {
    let mut b = v3();
    put64(&mut b, 72, 1 << 2);
    assert!(parse(&b).unwrap().has_external_data_file());
}

/// `qemuspecs:qcow2@v11.1.4§1`: incompatible bit 4 is Extended L2 Entries; it is read, not refused, and the header
/// reports the subcluster size (§12¶2: 32 subclusters per cluster).
#[test]
fn extended_l2_is_accepted() {
    let mut b = v3();
    put64(&mut b, 72, 1 << 4);
    let h = parse(&b).expect("extended L2 header");
    assert!(h.has_extended_l2());
    assert_eq!(h.cluster_size(), 65536);
    assert_eq!(h.subcluster_size(), 65536 / 32);
    // Without the bit the allocation unit is the whole cluster.
    assert!(!parse(&v3()).unwrap().has_extended_l2());
    assert_eq!(parse(&v3()).unwrap().subcluster_size(), 65536);
}

/// `qemuspecs:qcow2@v11.1.4§1` (`cluster_bits` note): with Extended L2 Entries `cluster_bits` is at least 14.
#[test]
fn extended_l2_needs_cluster_bits_of_14() {
    for (bits, ok) in [(13u32, false), (14, true)] {
        let mut b = v3();
        put64(&mut b, 72, 1 << 4);
        put32(&mut b, 20, bits);
        // Cluster-aligned table offsets for the smaller cluster.
        put64(&mut b, 40, 0x4000);
        put64(&mut b, 48, 0x8000);
        let r = parse(&b);
        if ok {
            assert!(r.is_ok(), "{r:?}");
        } else {
            assert!(
                matches!(r, Err(Error::Malformed(m)) if m.contains("cluster_bits")),
                "{r:?}"
            );
        }
    }
    // The same cluster_bits is fine without the bit.
    let mut b = v3();
    put32(&mut b, 20, 13);
    put64(&mut b, 40, 0x4000);
    put64(&mut b, 48, 0x8000);
    assert!(parse(&b).is_ok());
}

#[test]
fn corrupt_bit_is_refused_and_dirty_is_accepted() {
    let mut b = v3();
    put64(&mut b, 72, 1 << 1);
    assert!(matches!(parse(&b), Err(Error::Unsupported(m)) if m.contains("corrupt")));
    put64(&mut b, 72, 1);
    assert_eq!(parse(&b).unwrap().incompatible_features, 1);
}

#[test]
fn every_unknown_incompatible_bit_is_refused() {
    for bit in 5..64 {
        let mut b = v3();
        put64(&mut b, 72, 1 << bit);
        assert!(
            matches!(parse(&b), Err(Error::Unsupported(m)) if m.contains("unknown")),
            "bit {bit}"
        );
    }
}

#[test]
fn compatible_and_autoclear_bits_never_refuse() {
    let mut b = v3();
    put64(&mut b, 80, u64::MAX);
    put64(&mut b, 88, u64::MAX);
    assert!(parse(&b).is_ok());
}

#[test]
fn encryption_is_refused() {
    for m in [1, 2] {
        let mut b = v3();
        put32(&mut b, 32, m);
        assert!(
            matches!(parse(&b), Err(Error::Unsupported(w)) if w.contains("encryption")),
            "{m}"
        );
    }
    let mut b = v3();
    put32(&mut b, 32, 3);
    assert!(matches!(parse(&b), Err(Error::Malformed(_))));
}

#[test]
fn cluster_bits_bounds() {
    for bits in [0, 1, 8] {
        let mut b = v3();
        put32(&mut b, 20, bits);
        assert!(matches!(parse(&b), Err(Error::Malformed(_))), "{bits}");
    }
    // 9 and 21 are the inclusive ends; tables must stay cluster aligned at 9 (offsets here are multiples of 512).
    for bits in [9, 12, 21] {
        let mut b = v3();
        put32(&mut b, 20, bits);
        put64(&mut b, 40, 0x20_0000);
        put64(&mut b, 48, 0x40_0000);
        assert_eq!(parse(&b).unwrap().cluster_size(), 1 << bits, "{bits}");
    }
    for bits in [22, 31, 32, 63, 64, 0xffff_ffff] {
        let mut b = v3();
        put32(&mut b, 20, bits);
        assert!(matches!(parse(&b), Err(Error::TooLarge(_))), "{bits}");
    }
}

#[test]
fn backing_file_size_bound() {
    let mut b = v3();
    put64(&mut b, 8, 0x200);
    put32(&mut b, 16, 1023);
    assert!(parse(&b).is_ok());
    put32(&mut b, 16, 1024);
    assert!(matches!(parse(&b), Err(Error::Malformed(_))));
    put32(&mut b, 16, u32::MAX);
    assert!(matches!(parse(&b), Err(Error::Malformed(_))));
    // Undefined when there is no backing file (lines 33-36), so it is not checked.
    put64(&mut b, 8, 0);
    assert!(parse(&b).is_ok());
}

#[test]
fn refcount_order_bound() {
    for o in 0..=6 {
        let mut b = v3();
        put32(&mut b, 96, o);
        assert_eq!(parse(&b).unwrap().refcount_order, o);
    }
    for o in [7, 8, 255, u32::MAX] {
        let mut b = v3();
        put32(&mut b, 96, o);
        assert!(matches!(parse(&b), Err(Error::Malformed(_))), "{o}");
    }
}

#[test]
fn table_offsets_must_be_cluster_aligned() {
    let mut b = v3();
    put64(&mut b, 40, 0x3_0200);
    assert!(matches!(parse(&b), Err(Error::Malformed(m)) if m.contains("l1_table_offset")));
    let mut b = v3();
    put64(&mut b, 48, 1);
    assert!(matches!(parse(&b), Err(Error::Malformed(m)) if m.contains("refcount_table_offset")));
    // The same holds for version 2.
    let mut b = V2_HEAD;
    put64(&mut b, 40, 0x3_0001);
    assert!(matches!(parse(&b), Err(Error::Malformed(_))));
}

#[test]
fn l1_size_cap() {
    let mut b = v3();
    put32(&mut b, 36, 4_194_304); // 32 MiB of 8-byte entries
    assert_eq!(parse(&b).unwrap().l1_size, 4_194_304);
    put32(&mut b, 36, 4_194_305);
    assert!(matches!(parse(&b), Err(Error::TooLarge(_))));
    put32(&mut b, 36, u32::MAX);
    assert!(matches!(parse(&b), Err(Error::TooLarge(_))));
}

#[test]
fn refcount_table_clusters_cap() {
    // 64 KiB clusters: 128 clusters is exactly 8 MiB, QEMU's limit on the refcount table (spec lines 474-479).
    let mut b = v3();
    put32(&mut b, 56, 128);
    assert!(parse(&b).is_ok());
    put32(&mut b, 56, 129);
    assert!(matches!(parse(&b), Err(Error::TooLarge(_))));
    put32(&mut b, 56, u32::MAX);
    assert!(matches!(parse(&b), Err(Error::TooLarge(_))));
    // With 2 MB clusters the same count is far over the cap, and the product does not overflow.
    put32(&mut b, 20, 21);
    put64(&mut b, 40, 0x20_0000);
    put64(&mut b, 48, 0x40_0000);
    assert!(matches!(parse(&b), Err(Error::TooLarge(_))));
}

#[test]
fn tables_may_not_run_past_2_pow_64() {
    let mut b = v3();
    put64(&mut b, 40, u64::MAX - 0xffff); // aligned to 64 KiB, 8 bytes of table end at 2^64 - 0xfff8
    assert!(parse(&b).is_ok());
    put32(&mut b, 36, 0x2000); // 64 KiB of entries run past 2^64
    assert!(matches!(parse(&b), Err(Error::Malformed(m)) if m.contains("L1")));
    let mut b = v3();
    put64(&mut b, 48, u64::MAX - 0xffff);
    put32(&mut b, 56, 2);
    assert!(matches!(parse(&b), Err(Error::Malformed(m)) if m.contains("refcount")));
}

#[test]
fn snapshots_are_accepted_and_their_table_place_is_checked() {
    // `qemuspecs:qcow2@v11.1.4§1`: snapshots_offset "Must be aligned to a cluster boundary"; §13: the header's L1 table
    // stays the active one, so a count above zero is no reason to refuse the image.
    let mut b = v3();
    put32(&mut b, 60, 1);
    put64(&mut b, 64, 0x5_0000);
    let h = parse(&b).expect("an image with a snapshot opens");
    assert_eq!((h.nb_snapshots, h.snapshots_offset), (1, 0x5_0000));
    // Misaligned offset.
    put64(&mut b, 64, 0x5_0200);
    assert!(matches!(parse(&b), Err(Error::Malformed(m)) if m.contains("snapshots_offset")));
    // A table that runs past 2^64.
    put64(&mut b, 64, u64::MAX - 0xffff);
    put32(&mut b, 60, 3000);
    assert!(matches!(parse(&b), Err(Error::Malformed(m)) if m.contains("snapshot table")));
    // More snapshots than the crate's cap.
    put64(&mut b, 64, 0x5_0000);
    put32(&mut b, 60, 65_537);
    assert!(matches!(parse(&b), Err(Error::TooLarge(_))));
    put32(&mut b, 60, 65_536);
    assert!(parse(&b).is_ok());
    // With no snapshots the offset is not consulted (qemu leaves a stale one).
    put32(&mut b, 60, 0);
    put64(&mut b, 64, 0x5_0200);
    assert!(parse(&b).is_ok());
}

#[test]
fn short_source_is_out_of_range() {
    let b = v3();
    for len in 0..72 {
        assert!(
            matches!(
                parse(&b[..len]),
                Err(Error::OutOfRange { offset: 0, len: 72 })
            ),
            "{len}"
        );
    }
    for len in 72..104 {
        assert!(
            matches!(
                parse(&b[..len]),
                Err(Error::OutOfRange {
                    offset: 72,
                    len: 32
                })
            ),
            "{len}"
        );
    }
    // A version 2 image is complete at 72 bytes.
    assert!(parse(&V2_HEAD[..72]).is_ok());
}

/// A source that fails like a broken device.
struct Failing;

impl ByteSource for Failing {
    fn len(&self) -> u64 {
        u64::MAX
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<(), Error> {
        Err(Error::Source)
    }
}

#[test]
fn source_errors_propagate() {
    assert_eq!(Header::parse(&Failing), Err(Error::Source));
}

#[test]
fn truncation_sweep_never_panics() {
    for img in [&v3()[..], &V2_HEAD[..], &OVERLAY_HEAD[..], &V3_4K[..112]] {
        for len in 0..=img.len() {
            let _ = parse(&img[..len]);
        }
    }
}

#[test]
fn single_bit_flip_sweep_never_panics() {
    for img in [v3(), V2_HEAD, OVERLAY_HEAD] {
        for bit in 0..img.len() * 8 {
            let mut b = img;
            b[bit / 8] ^= 1 << (bit % 8);
            let _ = parse(&b);
        }
    }
    let mut b = [0u8; 112];
    b.copy_from_slice(&V3_4K[..112]);
    for bit in 0..112 * 8 {
        let mut c = b;
        c[bit / 8] ^= 1 << (bit % 8);
        let _ = parse(&c);
    }
}

#[test]
fn accepted_headers_have_sane_cluster_sizes() {
    // Whatever the flip, an accepted header has cluster_size in 512..=2 MiB, so cluster_size() cannot overflow.
    for bit in 0..112 * 8 {
        let mut b = v3();
        b[bit / 8] ^= 1 << (bit % 8);
        if let Ok(h) = parse(&b) {
            assert!((512..=2 << 20).contains(&h.cluster_size()));
        }
    }
}

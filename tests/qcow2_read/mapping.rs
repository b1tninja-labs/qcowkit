//! L1/L2 lookup and guest reads (`qcow2.read`). Images are built by hand so every branch has a test; the spec text is
//! `qcow2.rst` (QEMU v11.1.4) lines 511-622, cited where a bit is used.

use qcowkit::{ByteSource, ClusterKind, Error, Header, Image};

const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;
const CS: usize = 512;

/// An owned byte source.
struct Mem(Vec<u8>);

impl ByteSource for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.0.as_slice().read_at(offset, buf)
    }
}

fn header(version: u32, bits: u32, size: u64, l1_size: u32, l1_off: u64) -> Header {
    Header {
        version,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits: bits,
        size,
        crypt_method: 0,
        l1_size,
        l1_table_offset: l1_off,
        refcount_table_offset: 0,
        refcount_table_clusters: 0,
        nb_snapshots: 0,
        snapshots_offset: 0,
        incompatible_features: 0,
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4,
        header_length: if version == 2 { 72 } else { 104 },
        compression_type: 0,
    }
}

fn put(f: &mut [u8], off: usize, v: u64) {
    f[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// 512-byte clusters. Layout: header cluster 0, L1 at 512 (two entries), L2 for L1[0] at 1024, data clusters at 1536
/// (0xaa) and 2048 (0xbb). Virtual size is 128 clusters: two L2 tables of 64 entries each (spec line 534).
fn small_file(l1: [u64; 2], l2: &[(usize, u64)]) -> Vec<u8> {
    let mut f = vec![0u8; 5 * CS];
    put(&mut f, CS, l1[0]);
    put(&mut f, CS + 8, l1[1]);
    for &(i, e) in l2 {
        put(&mut f, 1024 + 8 * i, e);
    }
    f[1536..2048].fill(0xaa);
    f[2048..2560].fill(0xbb);
    f
}

fn small(version: u32, l2: &[(usize, u64)]) -> Image<Mem> {
    let h = header(version, 9, 128 * CS as u64, 2, CS as u64);
    Image::from_parts(Mem(small_file([1024, 0], l2)), h)
}

fn guest(cluster: usize) -> u64 {
    (cluster * CS) as u64
}

#[test]
fn l1_l2_lookup_reads_a_mapped_cluster() {
    // Cluster 5 -> host 1536, cluster 6 -> host 2048 (with the copied bit, which carries no mapping).
    let img = small(3, &[(5, 1536), (6, 0x800 | COPIED)]);
    assert_eq!(
        img.map_cluster(guest(5)),
        Ok(ClusterKind::Standard { host_offset: 1536 })
    );
    assert_eq!(
        img.map_cluster(guest(5) + 511),
        Ok(ClusterKind::Standard { host_offset: 1536 })
    );
    assert_eq!(
        img.map_cluster(guest(6)),
        Ok(ClusterKind::Standard { host_offset: 2048 })
    );
    let mut buf = [0u8; 10];
    img.read_at(guest(5) + 3, &mut buf).unwrap();
    assert_eq!(buf, [0xaa; 10]);
    img.read_at(guest(6) + 500, &mut buf).unwrap();
    assert_eq!(buf, [0xbb; 10]);
}

#[test]
fn unallocated_and_zero_clusters_read_as_zeros() {
    // Cluster 1 zero flag (bit 0) with a preallocation offset pointing at 0xaa data; cluster 2 zero flag, offset 0;
    // cluster 3 unallocated (entry 0); cluster 70 lies under L1[1] = 0 (unallocated L2 table).
    let img = small(3, &[(1, 0x600 | 1), (2, 1), (4, 1536)]);
    assert_eq!(img.map_cluster(guest(1)), Ok(ClusterKind::Zero));
    assert_eq!(img.map_cluster(guest(2)), Ok(ClusterKind::Zero));
    assert_eq!(img.map_cluster(guest(3)), Ok(ClusterKind::Unallocated));
    assert_eq!(img.map_cluster(guest(70)), Ok(ClusterKind::Unallocated));
    let mut buf = vec![0x55u8; 4 * CS];
    img.read_at(guest(1), &mut buf).unwrap();
    assert!(
        buf[..3 * CS].iter().all(|&b| b == 0),
        "zero, zero, unallocated"
    );
    assert!(
        buf[3 * CS..].iter().all(|&b| b == 0xaa),
        "cluster 4 is data"
    );
    let mut buf = vec![0x55u8; CS];
    img.read_at(guest(70), &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0));
}

#[test]
fn zero_flag_with_copied_bit_and_offset_zero_is_zero() {
    let img = small(3, &[(1, COPIED | 1)]);
    assert_eq!(img.map_cluster(guest(1)), Ok(ClusterKind::Zero));
}

#[test]
fn reads_span_clusters_and_l2_tables() {
    // Clusters 62..66 cross the boundary between L1[0] and L1[1] (64 entries per L2 table). Put an L2 table for
    // L1[1] at 2560 and map cluster 64 (its entry 0) to 1536.
    let mut f = small_file([1024, 2560], &[(62, 2048), (63, 0x600 | 1)]);
    f.resize(6 * CS, 0);
    put(&mut f, 2560, 1536);
    let h = header(3, 9, 128 * CS as u64, 2, CS as u64);
    let img = Image::from_parts(Mem(f), h);
    assert_eq!(
        img.map_cluster(guest(64)),
        Ok(ClusterKind::Standard { host_offset: 1536 })
    );
    let mut buf = vec![0x11u8; 4 * CS];
    img.read_at(guest(62), &mut buf).unwrap();
    assert!(buf[..CS].iter().all(|&b| b == 0xbb));
    assert!(buf[CS..2 * CS].iter().all(|&b| b == 0));
    assert!(buf[2 * CS..3 * CS].iter().all(|&b| b == 0xaa));
    assert!(buf[3 * CS..].iter().all(|&b| b == 0)); // cluster 65: unallocated
    // An unaligned start and end inside two clusters.
    let mut buf = [0u8; 20];
    img.read_at(guest(62) + 502, &mut buf).unwrap();
    assert_eq!(&buf[..10], &[0xbb; 10]);
    assert_eq!(&buf[10..], &[0; 10]);
}

#[test]
fn out_of_range_requests() {
    let img = small(3, &[(0, 1536)]);
    let size = 128 * CS as u64;
    assert_eq!(
        img.map_cluster(size),
        Err(Error::OutOfRange {
            offset: size,
            len: 1
        })
    );
    assert_eq!(
        img.map_cluster(u64::MAX),
        Err(Error::OutOfRange {
            offset: u64::MAX,
            len: 1
        })
    );
    assert!(img.map_cluster(size - 1).is_ok());
    let mut b = [0u8; 2];
    assert!(matches!(
        img.read_at(size - 1, &mut b),
        Err(Error::OutOfRange { .. })
    ));
    assert!(matches!(
        img.read_at(u64::MAX, &mut b),
        Err(Error::OutOfRange { .. })
    ));
    assert!(matches!(
        img.read_at(u64::MAX - 1, &mut b),
        Err(Error::OutOfRange { .. })
    ));
    let mut big = vec![0u8; 128 * CS + 1];
    assert!(matches!(
        img.read_at(0, &mut big),
        Err(Error::OutOfRange { .. })
    ));
    // Exactly the whole disk, and an empty read at the end, are fine.
    big.truncate(128 * CS);
    img.read_at(0, &mut big).unwrap();
    img.read_at(size, &mut []).unwrap();
    assert!(matches!(
        img.read_at(size + 1, &mut []),
        Err(Error::OutOfRange { .. })
    ));
}

#[test]
fn l1_index_past_l1_size_is_malformed() {
    // The spec is silent on this case, so it is Malformed (see map_cluster). l1_size 1 hides L1[1].
    let h = header(3, 9, 128 * CS as u64, 1, CS as u64);
    let img = Image::from_parts(Mem(small_file([1024, 0], &[])), h);
    assert!(img.map_cluster(guest(63)).is_ok());
    assert!(matches!(
        img.map_cluster(guest(64)),
        Err(Error::Malformed(_))
    ));
    let mut b = [0u8; 1];
    assert!(matches!(
        img.read_at(guest(64), &mut b),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn l1_entry_checks() {
    let h = || header(3, 9, 128 * CS as u64, 2, CS as u64);
    let ok =
        |l1: u64| Image::from_parts(Mem(small_file([l1, 0], &[(0, 1536)])), h()).map_cluster(0);
    assert_eq!(ok(1024), Ok(ClusterKind::Standard { host_offset: 1536 }));
    assert_eq!(
        ok(0x400 | COPIED),
        Ok(ClusterKind::Standard { host_offset: 1536 })
    );
    assert_eq!(ok(0), Ok(ClusterKind::Unallocated));
    assert_eq!(ok(COPIED), Ok(ClusterKind::Unallocated)); // offset 0: unallocated (line 551)
    // Reserved bits 0-8 and 56-62 (lines 548, 555).
    for bit in (0..9).chain(56..63) {
        assert!(
            matches!(ok(0x400 | 1 << bit), Err(Error::Malformed(_))),
            "L1 bit {bit}"
        );
        assert!(
            matches!(ok(1 << bit), Err(Error::Malformed(_))),
            "L1 bit {bit} with offset 0"
        );
    }
    // Cluster alignment: bits 0-8 are reserved, so use a 1 KiB cluster for a 512-aligned, 1 KiB-misaligned offset.
    let mut f = vec![0u8; 8 * 1024];
    put(&mut f, 1024, 3 * 512); // L1[0] = 1536, not 1024-aligned
    let img = Image::from_parts(Mem(f), header(3, 10, 1 << 20, 1, 1024));
    assert!(matches!(img.map_cluster(0), Err(Error::Malformed(_))));
    // L2 table outside the source, or only partly inside (it is exactly one cluster, line 519).
    assert!(matches!(ok(1024 * 100), Err(Error::Malformed(_))));
    assert!(
        matches!(ok(2560), Err(Error::Malformed(_))),
        "table would end past the source"
    );
    // (the table's content is data here, so only the table-location error must be absent)
    assert!(
        !matches!(
            ok(2048),
            Err(Error::Malformed("L2 table outside the source"))
        ),
        "table ends exactly at the source end"
    );
    // Bit 55, the top bit of the offset field (line 550), is part of the offset, not ignored.
    assert!(matches!(ok(1 << 55), Err(Error::Malformed(_))));
    // A table that starts inside the source but ends past it, with its first entry readable and zero.
    let mut f = small_file([0x800, 0], &[]);
    f.truncate(0x800 + 100);
    let img = Image::from_parts(Mem(f), h());
    assert_eq!(
        img.map_cluster(0),
        Err(Error::Malformed("L2 table outside the source"))
    );
    // L2 offset at the top of the 56-bit field: the add must not overflow or panic.
    assert!(matches!(
        ok(((1u64 << 56) - 1) & !511),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn l1_table_location_is_checked() {
    let f = small_file([1024, 0], &[]);
    // L1 table outside the source, and an offset that overflows.
    for off in [10_000u64, u64::MAX, u64::MAX - 7, u64::MAX - 8 * 64] {
        let img = Image::from_parts(Mem(f.clone()), header(3, 9, 128 * CS as u64, 2, off));
        assert!(
            matches!(img.map_cluster(0), Err(Error::Malformed(_))),
            "l1 at {off}"
        );
        assert!(
            matches!(img.map_cluster(guest(64)), Err(Error::Malformed(_))),
            "l1 at {off}"
        );
    }
}

#[test]
fn l2_entry_checks() {
    let one = |v: u64, ver: u32| small(ver, &[(0, v)]).map_cluster(0);
    // Compressed (bit 62, `qemuspecs:qcow2@v11.1.4§11`): a different descriptor, so the standard reserved bits and the
    // zero flag mean nothing in it. With 512-byte clusters x = 61: the offset is bits 0-55 (56-60 must be 0) and bit
    // 61 counts one extra sector.
    assert_eq!(
        one(COMPRESSED | 0x600 | 1, 3),
        Ok(ClusterKind::Compressed {
            host_offset: 0x601,
            size: 512 - 1
        })
    );
    assert_eq!(
        one(COMPRESSED | COPIED | 0x600, 3),
        Ok(ClusterKind::Compressed {
            host_offset: 0x600,
            size: 512
        })
    );
    assert_eq!(
        one(COMPRESSED | (1 << 61) | 0x600, 2),
        Ok(ClusterKind::Compressed {
            host_offset: 0x600,
            size: 1024
        })
    );
    // An offset past the source, and offset bits above 55.
    assert!(matches!(
        one(COMPRESSED | 0x10_0000, 3),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        one(COMPRESSED | (1 << 58) | 0x600, 3),
        Err(Error::Malformed(_))
    ));
    // Reserved bits 1-8 and 56-61 (lines 589, 597).
    for bit in (1..9).chain(56..62) {
        assert!(
            matches!(one(0x600 | 1 << bit, 3), Err(Error::Malformed(_))),
            "L2 bit {bit}"
        );
        assert!(
            matches!(one(1 << bit, 3), Err(Error::Malformed(_))),
            "L2 bit {bit}, offset 0"
        );
    }
    // The zero flag is always 0 in version 2 (line 586), valid in version 3.
    assert!(matches!(one(1, 2), Err(Error::Malformed(_))));
    assert!(matches!(one(0x600 | 1, 2), Err(Error::Malformed(_))));
    assert_eq!(one(1, 3), Ok(ClusterKind::Zero));
    // Version 2 mapping otherwise works the same.
    assert_eq!(
        one(1536, 2),
        Ok(ClusterKind::Standard { host_offset: 1536 })
    );
    assert_eq!(one(0, 2), Ok(ClusterKind::Unallocated));
    // Offset 0 with bit 63 set needs an external data file (line 593): refused.
    assert!(matches!(one(COPIED, 3), Err(Error::Malformed(_))));
    assert!(
        matches!(one(1 << 55, 3), Err(Error::Malformed(_))),
        "bit 55 is an offset bit"
    );
    // Host offset must be cluster aligned and, for a standard cluster, inside the source.
    assert!(matches!(one(1536 + 512 * 100, 3), Err(Error::Malformed(_))));
    assert!(
        matches!(one(2560, 3), Err(Error::Malformed(_))),
        "first byte at the source end"
    );
    assert!(matches!(
        one(((1u64 << 56) - 1) & !511, 3),
        Err(Error::Malformed(_))
    ));
    assert_eq!(
        one(2048, 3),
        Ok(ClusterKind::Standard { host_offset: 2048 })
    );
    // Misalignment needs a cluster larger than the 512-byte granularity of bits 9-55.
    let mut f = vec![0u8; 8 * 1024];
    put(&mut f, 1024, 2048); // L1[0] -> L2 at 2048
    put(&mut f, 2048, 3 * 512); // 1536 is not 1 KiB aligned
    put(&mut f, 2056, 0x1000 | 1); // zero cluster with a aligned preallocation
    put(&mut f, 2064, 0x600 | 1); // zero cluster with a misaligned preallocation
    let img = Image::from_parts(Mem(f), header(3, 10, 1 << 20, 1, 1024));
    assert!(matches!(img.map_cluster(0), Err(Error::Malformed(_))));
    assert_eq!(img.map_cluster(1024), Ok(ClusterKind::Zero));
    assert!(matches!(img.map_cluster(2048), Err(Error::Malformed(_))));
}

#[test]
fn a_standard_cluster_cut_short_by_the_source_reads_zeros_past_the_end() {
    // Host cluster at 2048 but the file ends at 2048 + 100.
    let mut f = small_file([1024, 0], &[(0, 2048)]);
    f.truncate(2048 + 100);
    let img = Image::from_parts(Mem(f), header(3, 9, 128 * CS as u64, 2, CS as u64));
    let mut b = vec![0x77u8; CS];
    img.read_at(0, &mut b).unwrap();
    assert!(b[..100].iter().all(|&x| x == 0xbb));
    assert!(b[100..].iter().all(|&x| x == 0));
}

#[test]
fn bad_cluster_bits_is_malformed_not_a_panic() {
    for bits in [0, 8, 32, 63, 64, 1000, u32::MAX] {
        let img = Image::from_parts(
            Mem(small_file([1024, 0], &[])),
            header(3, bits, 1 << 20, 2, CS as u64),
        );
        assert!(
            matches!(img.map_cluster(0), Err(Error::Malformed(_))),
            "bits {bits}"
        );
        let mut b = [0u8; 4];
        assert!(img.read_at(0, &mut b).is_err(), "bits {bits}");
    }
}

#[test]
fn a_larger_cluster_size_maps_and_reads() {
    // 64 KiB clusters: 8192 L2 entries per table. L1 at 64K, L2 at 128K, data at 192K and 256K.
    let cs = 65536usize;
    let mut f = vec![0u8; 5 * cs];
    put(&mut f, cs, (2 * cs) as u64);
    put(&mut f, 2 * cs + 8 * 3, (3 * cs) as u64);
    put(&mut f, 2 * cs + 8 * 4, (4 * cs) as u64 | COPIED);
    put(&mut f, 2 * cs + 8 * 5, 1);
    f[3 * cs..4 * cs].fill(0xaa);
    f[4 * cs..5 * cs].fill(0xbb);
    f[3 * cs + 65535] = 0x01;
    let img = Image::from_parts(Mem(f), header(3, 16, 1 << 30, 1, cs as u64));
    assert_eq!(
        img.map_cluster(3 * cs as u64 + 7),
        Ok(ClusterKind::Standard {
            host_offset: 3 * cs as u64
        })
    );
    assert_eq!(img.map_cluster(5 * cs as u64), Ok(ClusterKind::Zero));
    assert_eq!(img.map_cluster(6 * cs as u64), Ok(ClusterKind::Unallocated));
    let mut b = [0u8; 4];
    img.read_at(4 * cs as u64 - 2, &mut b).unwrap();
    assert_eq!(b, [0xaa, 0x01, 0xbb, 0xbb]);
}

#[test]
fn the_recorded_real_image_maps_as_qemu_img_says() {
    // tests/oracle/recorded/v3-4k.map.json: data at guest 0 (host 20480) and guest 196608 (host 24576), 4 KiB each,
    // the rest zero/unallocated; virtual size 262144, cluster size 4096. The header fields are read by hand at the
    // offsets of spec lines 14-72 (cluster_bits 20-23, size 24-31, l1_size 36-39, l1_table_offset 40-47).
    let bytes: &[u8] = include_bytes!("../oracle/recorded/v3-4k.qcow2");
    let be32 = |o: usize| u32::from_be_bytes(bytes[o..o + 4].try_into().unwrap());
    let be64 = |o: usize| u64::from_be_bytes(bytes[o..o + 8].try_into().unwrap());
    let h = header(be32(4), be32(20), be64(24), be32(36), be64(40));
    assert_eq!((h.version, h.cluster_bits, h.size), (3, 12, 262_144));
    let img = Image::from_parts(Mem(bytes.to_vec()), h);
    for c in 0..64u64 {
        let want = match c {
            0 => ClusterKind::Standard { host_offset: 20480 },
            48 => ClusterKind::Standard { host_offset: 24576 },
            _ => ClusterKind::Unallocated,
        };
        assert_eq!(img.map_cluster(c * 4096), Ok(want), "cluster {c}");
    }
    let mut b = [0u8; 11];
    img.read_at(0, &mut b).unwrap();
    assert_eq!(&b, b"HELLO-QCOW2");
    let mut b = [0u8; 4];
    img.read_at(200_000, &mut b).unwrap();
    assert_eq!(&b, b"TAIL");
    let mut all = vec![0u8; 262_144];
    img.read_at(0, &mut all).unwrap();
    assert_eq!(all.iter().filter(|&&x| x != 0).count(), 11 + 4);
}

#[test]
fn flipping_single_bits_of_table_entries_never_panics() {
    let base = small_file([1024, 0], &[(0, 1536), (1, 2048), (2, 1), (63, 1536)]);
    for version in [2, 3] {
        for table in [CS, 1024] {
            for entry in 0..2 {
                for bit in 0..64 {
                    let mut f = base.clone();
                    let at = table + entry * 8;
                    let v = u64::from_be_bytes(f[at..at + 8].try_into().unwrap());
                    put(&mut f, at, v ^ (1 << bit));
                    let img = Image::from_parts(
                        Mem(f),
                        header(version, 9, 128 * CS as u64, 2, CS as u64),
                    );
                    for c in 0..128 {
                        let _ = img.map_cluster(guest(c));
                    }
                    let mut buf = vec![0u8; 128 * CS];
                    let _ = img.read_at(0, &mut buf);
                    let mut small = [0u8; 700];
                    let _ = img.read_at(guest(62) + 300, &mut small);
                }
            }
        }
    }
}

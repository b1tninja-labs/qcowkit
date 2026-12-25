//! Extended L2 entries (`qemuspecs:qcow2@v11.1.4§12`), hand-built images so every branch has a test. Clusters are
//! 16384 bytes (the smallest `cluster_bits` of 14 that §1 allows with this feature), so a subcluster is 512 bytes
//! and an L2 table holds 16384 / 16 = 1024 entries (§12¶3).

use qcowkit::{ByteSource, ClusterKind, Error, Header, Image, SubclusterKind};

const CS: usize = 16384;
const SUB: usize = CS / 32;
const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;
/// Layout: 0 header, 1 L1 (`CS`), 2 L2 (`2 * CS`), 3 data cluster (`3 * CS`), 4 second L2, 5 second data.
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

fn header(size: u64, l1_size: u32) -> Header {
    Header {
        version: 3,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits: 14,
        size,
        crypt_method: 0,
        l1_size,
        l1_table_offset: L1 as u64,
        refcount_table_offset: 0,
        refcount_table_clusters: 0,
        nb_snapshots: 0,
        snapshots_offset: 0,
        incompatible_features: 1 << 4,
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4,
        header_length: 104,
        compression_type: 0,
    }
}

fn put(f: &mut [u8], off: usize, v: u64) {
    f[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// One L2 table at `L2` whose entry `index` is (`desc`, `bitmap`); data cluster at `DATA` where subcluster `k` is
/// filled with `0x10 + k`.
fn image(index: usize, desc: u64, bitmap: u64) -> Image<Mem> {
    Image::from_parts(Mem(image_bytes(index, desc, bitmap)), header(1 << 24, 1))
}

fn image_bytes(index: usize, desc: u64, bitmap: u64) -> Vec<u8> {
    let mut f = vec![0u8; 4 * CS];
    put(&mut f, L1, COPIED | L2 as u64);
    put(&mut f, L2 + 16 * index, desc);
    put(&mut f, L2 + 16 * index + 8, bitmap);
    for k in 0..32 {
        f[DATA + k * SUB..DATA + (k + 1) * SUB].fill(0x10 + u8::try_from(k).unwrap());
    }
    f
}

fn desc(host: usize) -> u64 {
    COPIED | host as u64
}

fn bitmap(alloc: u32, zero: u32) -> u64 {
    (u64::from(zero) << 32) | u64::from(alloc)
}

fn sub(img: &Image<Mem>, index: usize, k: usize) -> Result<SubclusterKind, Error> {
    img.map_subcluster(((index * CS) + k * SUB) as u64)
}

#[test]
fn bitmap_halves_and_bit_order() {
    // Subclusters 0 and 3 allocated, 1 zero, 31 allocated, 30 zero (bit x of each half is subcluster x).
    let a = (1u32 << 0) | (1 << 3) | (1 << 31);
    let z = (1u32 << 1) | (1 << 30);
    let img = image(0, desc(DATA), bitmap(a, z));
    let host = |k: usize| (DATA + k * SUB) as u64;
    assert_eq!(
        sub(&img, 0, 0),
        Ok(SubclusterKind::Standard {
            host_offset: host(0)
        })
    );
    assert_eq!(sub(&img, 0, 1), Ok(SubclusterKind::Zero));
    assert_eq!(sub(&img, 0, 2), Ok(SubclusterKind::Unallocated));
    assert_eq!(
        sub(&img, 0, 3),
        Ok(SubclusterKind::Standard {
            host_offset: host(3)
        })
    );
    assert_eq!(sub(&img, 0, 30), Ok(SubclusterKind::Zero));
    assert_eq!(
        sub(&img, 0, 31),
        Ok(SubclusterKind::Standard {
            host_offset: host(31)
        })
    );
    // Any byte of a subcluster maps to the subcluster start.
    assert_eq!(
        img.map_subcluster(3 * SUB as u64 + 77),
        Ok(SubclusterKind::Standard {
            host_offset: host(3)
        })
    );
    // The cluster as a whole is mixed.
    assert!(matches!(img.map_cluster(0), Err(Error::Unsupported(m)) if m.contains("differ")));
}

#[test]
fn read_at_returns_each_subcluster_by_its_own_state() {
    let a = (1u32 << 0) | (1 << 3) | (1 << 31);
    let z = (1u32 << 1) | (1 << 30);
    let img = image(0, desc(DATA), bitmap(a, z));
    let mut got = vec![0xffu8; CS];
    img.read_at(0, &mut got).unwrap();
    for k in 0..32 {
        let want = if a >> k & 1 != 0 {
            0x10 + u8::try_from(k).unwrap()
        } else {
            0
        };
        assert!(
            got[k * SUB..(k + 1) * SUB].iter().all(|&b| b == want),
            "subcluster {k}"
        );
    }
    // A read that starts and ends inside subclusters, spanning an allocated, a zero and an unallocated one.
    let mut part = vec![0xffu8; 2 * SUB];
    img.read_at(3 * SUB as u64 + 100, &mut part).unwrap();
    assert!(part[..SUB - 100].iter().all(|&b| b == 0x13));
    assert!(part[SUB - 100..].iter().all(|&b| b == 0));
}

#[test]
fn uniform_clusters_keep_their_cluster_kind() {
    let all = bitmap(u32::MAX, 0);
    let img = image(0, desc(DATA), all);
    assert_eq!(
        img.map_cluster(0),
        Ok(ClusterKind::Standard {
            host_offset: DATA as u64
        })
    );
    assert_eq!(
        image(0, desc(DATA), bitmap(0, u32::MAX)).map_cluster(0),
        Ok(ClusterKind::Zero)
    );
    assert_eq!(image(0, 0, 0).map_cluster(0), Ok(ClusterKind::Unallocated));
    // Unallocated with a leftover host offset and the copied bit is still unallocated (no subcluster allocated).
    assert_eq!(
        image(0, desc(DATA), 0).map_cluster(0),
        Ok(ClusterKind::Unallocated)
    );
    // Zero subclusters may carry a host offset ("may or may not be set", §12¶8) or none.
    assert_eq!(
        image(0, 0, bitmap(0, u32::MAX)).map_cluster(0),
        Ok(ClusterKind::Zero)
    );
}

#[test]
fn entries_are_128_bits_and_l1_splits_at_1024() {
    // Entry 5 of the table is at byte 80, not 40; clusters 0..4 are unallocated.
    let img = image(5, desc(DATA), bitmap(u32::MAX, 0));
    assert_eq!(img.map_cluster(0), Ok(ClusterKind::Unallocated));
    assert_eq!(
        img.map_cluster(5 * CS as u64),
        Ok(ClusterKind::Standard {
            host_offset: DATA as u64
        })
    );
    // Cluster 1024 is entry 0 of the second L2 table (l2_entries = 1024, not 2048), reached through L1[1].
    let mut f = vec![0u8; 6 * CS];
    put(&mut f, L1, 0);
    put(&mut f, L1 + 8, COPIED | (4 * CS) as u64);
    put(&mut f, 4 * CS, desc(5 * CS));
    put(&mut f, 4 * CS + 8, bitmap(1, 0));
    f[5 * CS..5 * CS + SUB].fill(0x5a);
    let img = Image::from_parts(Mem(f), header(2048 * CS as u64, 2));
    assert_eq!(
        img.map_cluster(1023 * CS as u64),
        Ok(ClusterKind::Unallocated)
    );
    assert_eq!(
        img.map_subcluster(1024 * CS as u64),
        Ok(SubclusterKind::Standard {
            host_offset: 5 * CS as u64
        })
    );
    let mut b = [0u8; 8];
    img.read_at(1024 * CS as u64 + 4, &mut b).unwrap();
    assert_eq!(b, [0x5a; 8]);
    // 2048 clusters of 16 KiB needs two L1 entries; a third index is past l1_size.
    let past = Image::from_parts(Mem(vec![0u8; 6 * CS]), header(3072 * CS as u64, 2));
    assert!(matches!(
        past.map_cluster(2048 * CS as u64),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn contradictory_entries_are_malformed() {
    // Allocated and zero on the same subcluster (§12¶8: "the allocation status bit must be unset").
    let both = image(0, desc(DATA), bitmap(1, 1));
    assert!(matches!(both.map_subcluster(0), Err(Error::Malformed(m)) if m.contains("both")));
    assert!(matches!(both.map_cluster(0), Err(Error::Malformed(_))));
    // The conflict is in another subcluster than the one asked for: still refused (the entry is invalid).
    assert!(matches!(
        both.map_subcluster(SUB as u64),
        Err(Error::Malformed(_))
    ));
    // Allocated subcluster with no host offset (§12¶8: "must contain a valid offset").
    let nohost = image(0, 0, bitmap(1 << 4, 0));
    assert!(matches!(nohost.map_subcluster(0), Err(Error::Malformed(_))));
    assert!(matches!(nohost.map_cluster(0), Err(Error::Malformed(_))));
    // Bit 0 of the standard descriptor is always 0 with extended L2 entries (§11).
    let zf = image(0, desc(DATA) | 1, 0);
    assert!(matches!(zf.map_subcluster(0), Err(Error::Malformed(m)) if m.contains("zero flag")));
    // Reserved descriptor bits and a misaligned host offset are checked as for standard entries.
    assert!(matches!(
        image(0, desc(DATA) | 2, bitmap(1, 0)).map_subcluster(0),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        image(0, desc(DATA + 512), bitmap(1, 0)).map_subcluster(0),
        Err(Error::Malformed(_))
    ));
    // Host offset 0 with the copied bit means an external data file, which is refused.
    assert!(matches!(
        image(0, COPIED, bitmap(0, 0)).map_subcluster(0),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn compressed_clusters_have_no_subclusters() {
    // §12¶2: a compressed cluster has no subclusters and is described as in an image without the feature; the bitmap
    // field is reserved (§12, "Subcluster Allocation Bitmap (for compressed clusters)"). cluster_bits 14: x = 56, the
    // sector count is bits 56-61. Data: a stored deflate block of one cluster, at DATA.
    let plain: Vec<u8> = (0..CS).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let n = u16::try_from(CS).unwrap();
    let mut stream = vec![1u8];
    stream.extend_from_slice(&n.to_le_bytes());
    stream.extend_from_slice(&(!n).to_le_bytes());
    stream.extend_from_slice(&plain);
    let extra = ((stream.len() - 1) / 512) as u64;
    let d = COMPRESSED | (extra << 56) | DATA as u64;
    let mut f = image_bytes(0, d, 0);
    f.resize(DATA + stream.len(), 0);
    f[DATA..DATA + stream.len()].copy_from_slice(&stream);
    let img = Image::from_parts(Mem(f.clone()), header(1 << 24, 1));
    let kind = ClusterKind::Compressed {
        host_offset: DATA as u64,
        size: (extra + 1) * 512,
    };
    assert_eq!(img.map_cluster(0), Ok(kind));
    // Every subcluster reports the compressed cluster.
    for k in [0, 1, 31] {
        assert_eq!(
            sub(&img, 0, k),
            Ok(SubclusterKind::Compressed {
                host_offset: DATA as u64,
                size: (extra + 1) * 512
            }),
            "subcluster {k}"
        );
    }
    let mut got = vec![0u8; CS];
    img.read_at(0, &mut got).unwrap();
    assert_eq!(got, plain);
    // A read that starts in the middle of a subcluster and runs across several.
    let mut part = vec![0u8; 3 * SUB];
    img.read_at(SUB as u64 + 7, &mut part).unwrap();
    assert_eq!(part, plain[SUB + 7..SUB + 7 + 3 * SUB]);
    // A nonzero bitmap in a compressed cluster breaks "Reserved (set to 0)".
    let bad = image(0, d, u64::MAX);
    assert!(matches!(bad.map_cluster(0), Err(Error::Malformed(_))));
    assert!(matches!(bad.map_subcluster(0), Err(Error::Malformed(_))));
    let mut b = [0u8; 4];
    assert!(matches!(bad.read_at(0, &mut b), Err(Error::Malformed(_))));
}

#[test]
fn the_subcluster_must_start_inside_the_source() {
    // The file ends in the middle of the data cluster: subcluster 2 starts inside, subcluster 20 does not.
    let mut f = image_bytes(0, desc(DATA), bitmap((1 << 2) | (1 << 20), 0));
    f.truncate(DATA + 3 * SUB);
    let img = Image::from_parts(Mem(f), header(1 << 24, 1));
    assert!(matches!(
        sub(&img, 0, 2),
        Ok(SubclusterKind::Standard { .. })
    ));
    assert!(matches!(sub(&img, 0, 20), Err(Error::Malformed(_))));
    let mut b = vec![0xffu8; SUB];
    img.read_at(2 * SUB as u64, &mut b).unwrap();
    assert!(b.iter().all(|&x| x == 0x12));
}

#[test]
fn from_parts_with_small_clusters_is_malformed() {
    let mut h = header(1 << 20, 1);
    h.cluster_bits = 13;
    let img = Image::from_parts(Mem(vec![0u8; 8 * 8192]), h);
    assert!(matches!(img.map_cluster(0), Err(Error::Malformed(_))));
}

#[test]
fn hostile_extended_images_do_not_panic() {
    // Random L1/L2 words (deterministic xorshift); every read either works or returns an error, none panics.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..3000 {
        let mut f = vec![0u8; 4 * CS];
        put(&mut f, L1, COPIED | L2 as u64);
        for off in [L2, L2 + 8, L2 + 16, L2 + 24, L1] {
            put(&mut f, off, next());
        }
        // Keep L1 pointing at the table most of the time so the entries are reached.
        if next() % 4 != 0 {
            put(&mut f, L1, COPIED | L2 as u64);
        }
        let img = Image::from_parts(Mem(f), header(1 << 21, 1));
        let mut buf = vec![0u8; 3 * CS];
        let _ = img.read_at(100, &mut buf);
        let _ = img.map_cluster(CS as u64);
        let _ = img.map_subcluster(CS as u64 + 600);
    }
}

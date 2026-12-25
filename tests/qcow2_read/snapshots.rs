//! Opening and reading an image that has internal snapshots (`qemuspecs:qcow2@v11.1.4§13`). Hand-built: 512-byte
//! clusters, one guest cluster mapped in the live (active) view to `0xbb` data and, in the snapshot's own L1 table, to
//! `0xaa` data. The header's L1 table is the live guest view; the snapshot table only lists the others.

use qcowkit::encode::header_v3;
use qcowkit::snapshots::list;
use qcowkit::{ClusterKind, Error, Header, Image};

const CS: usize = 512;
const COPIED: u64 = 1 << 63;

// Cluster numbers of the hand-built file.
const ACTIVE_L1: usize = 1;
const ACTIVE_L2: usize = 2;
const ACTIVE_DATA: usize = 3;
const SNAP_L1: usize = 4;
const SNAP_L2: usize = 5;
const SNAP_DATA: usize = 6;
const SNAP_TABLE: usize = 7;

fn put(f: &mut [u8], off: usize, v: u64) {
    f[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// The header of the hand-built image: version 3, 512-byte clusters, 64 guest clusters (one L2 table), one snapshot.
fn base_header() -> Header {
    Header {
        version: 3,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits: 9,
        size: 64 * CS as u64,
        crypt_method: 0,
        l1_size: 1,
        l1_table_offset: (ACTIVE_L1 * CS) as u64,
        refcount_table_offset: 0,
        refcount_table_clusters: 0,
        nb_snapshots: 1,
        snapshots_offset: (SNAP_TABLE * CS) as u64,
        incompatible_features: 0,
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4,
        header_length: 104,
        compression_type: 0,
    }
}

/// One snapshot table entry (`§13`): version 3, so 24 bytes of extra data, an ID of "1" and the name "snap".
fn snapshot_entry(l1_offset: u64, l1_size: u32) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&l1_offset.to_be_bytes());
    e.extend_from_slice(&l1_size.to_be_bytes());
    e.extend_from_slice(&1u16.to_be_bytes()); // id length
    e.extend_from_slice(&4u16.to_be_bytes()); // name length
    e.extend_from_slice(&1_000u32.to_be_bytes()); // date, seconds
    e.extend_from_slice(&0u32.to_be_bytes()); // date, nanoseconds
    e.extend_from_slice(&0u64.to_be_bytes()); // vm clock
    e.extend_from_slice(&0u32.to_be_bytes()); // vm state size, 32 bits
    e.extend_from_slice(&24u32.to_be_bytes()); // extra data size
    e.extend_from_slice(&0u64.to_be_bytes()); // vm state size, 64 bits
    e.extend_from_slice(&(64 * CS as u64).to_be_bytes()); // disk size
    e.extend_from_slice(&u64::MAX.to_be_bytes()); // icount -1
    e.extend_from_slice(b"1snap");
    while e.len() % 8 != 0 {
        e.push(0);
    }
    e
}

/// The image: the active L1 maps guest cluster 5 to `0xbb` data, the snapshot's L1 maps it to `0xaa` data, guest
/// cluster 6 is mapped to the same `0xcc` cluster by neither (unallocated in both views).
fn image_with(h: &Header) -> Vec<u8> {
    let mut f = vec![0u8; 8 * CS];
    f[..104].copy_from_slice(&header_v3(h));
    put(&mut f, ACTIVE_L1 * CS, (ACTIVE_L2 * CS) as u64 | COPIED);
    put(
        &mut f,
        ACTIVE_L2 * CS + 5 * 8,
        (ACTIVE_DATA * CS) as u64 | COPIED,
    );
    f[ACTIVE_DATA * CS..(ACTIVE_DATA + 1) * CS].fill(0xbb);
    put(&mut f, SNAP_L1 * CS, (SNAP_L2 * CS) as u64);
    put(&mut f, SNAP_L2 * CS + 5 * 8, (SNAP_DATA * CS) as u64);
    f[SNAP_DATA * CS..(SNAP_DATA + 1) * CS].fill(0xaa);
    let e = snapshot_entry((SNAP_L1 * CS) as u64, 1);
    f[SNAP_TABLE * CS..SNAP_TABLE * CS + e.len()].copy_from_slice(&e);
    f
}

fn guest(img: &Image<&[u8]>) -> Vec<u8> {
    let mut v = vec![0u8; 64 * CS];
    img.read_at(0, &mut v).expect("read the whole guest");
    v
}

#[test]
fn an_image_with_a_snapshot_opens_and_reads_the_active_view() {
    let h = base_header();
    let f = image_with(&h);
    let img = Image::open(&f[..]).expect("an image with a snapshot opens");
    assert_eq!(img.header().nb_snapshots, 1);
    assert_eq!(
        img.map_cluster(5 * CS as u64),
        Ok(ClusterKind::Standard {
            host_offset: (ACTIVE_DATA * CS) as u64
        })
    );
    let g = guest(&img);
    // Guest cluster 5 is the live data, not the snapshotted one; everything else reads as zeros.
    assert!(g[5 * CS..6 * CS].iter().all(|&b| b == 0xbb));
    assert!(g[..5 * CS].iter().all(|&b| b == 0));
    assert!(g[6 * CS..].iter().all(|&b| b == 0));
}

#[test]
fn the_snapshot_table_is_listed_and_names_the_other_view() {
    let h = base_header();
    let f = image_with(&h);
    let img = Image::open(&f[..]).unwrap();
    let snaps = list(&f[..], img.header()).unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].name, b"snap");
    assert_eq!(snaps[0].l1_table_offset, (SNAP_L1 * CS) as u64);
    // Reading through the snapshot's L1 table (a header that names it as the active one) gives the snapshotted data,
    // which shows the two views are different and that only the header's L1 table is the live one.
    let mut other = h.clone();
    other.l1_table_offset = snaps[0].l1_table_offset;
    let view = Image::from_parts(&f[..], other);
    let g = guest(&view);
    assert!(g[5 * CS..6 * CS].iter().all(|&b| b == 0xaa));
}

#[test]
fn a_snapshot_table_the_reader_never_consults_does_not_stop_reads() {
    // §13: the table is a directory. Reads follow the header's L1 table, so a table that lies past the end of the file
    // does not stop open or read; listing it is the call that reports the damage.
    let mut h = base_header();
    h.snapshots_offset = 0x10_0000;
    let f = image_with(&h);
    let img = Image::open(&f[..]).expect("open does not read the snapshot table");
    assert!(guest(&img)[5 * CS..6 * CS].iter().all(|&b| b == 0xbb));
    assert!(matches!(
        list(&f[..], img.header()),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn a_misaligned_or_oversized_snapshot_table_is_refused_at_open() {
    // §1: snapshots_offset "Must be aligned to a cluster boundary".
    let mut h = base_header();
    h.snapshots_offset += 8;
    let f = image_with(&h);
    assert!(matches!(
        Image::open(&f[..]),
        Err(Error::Malformed(m)) if m.contains("snapshots_offset")
    ));
    // A count past the crate's cap is refused before anything is sized from it.
    let mut h = base_header();
    h.nb_snapshots = u32::MAX;
    let f = image_with(&h);
    assert!(matches!(Image::open(&f[..]), Err(Error::TooLarge(_))));
}

#[test]
fn no_snapshots_leaves_a_stale_offset_alone() {
    // qemu leaves snapshots_offset behind when the last snapshot is deleted; with a count of 0 it is not consulted.
    let mut h = base_header();
    h.nb_snapshots = 0;
    h.snapshots_offset = 12_345;
    let f = image_with(&h);
    let img = Image::open(&f[..]).unwrap();
    assert!(guest(&img)[5 * CS..6 * CS].iter().all(|&b| b == 0xbb));
}

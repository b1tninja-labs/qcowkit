//! External data files (`qcow2.data-file`; `qemuspecs:qcow2@v11.1.4§1` incompatible bit 2 and autoclear bit 1, `§4` and
//! `§5` for the name extension, `§11` for the descriptor). Images are built by hand: the metadata file here holds only
//! the header, one L1 table and one L2 table, and the guest clusters are in a second source.

#![allow(clippy::cast_possible_truncation)]

use qcowkit::ext::{Extensions, external_data_file_name};
use qcowkit::{ByteSource, ClusterKind, Error, Header, Image, NoDataFile};

const CS: usize = 512;
const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;
const EXT_DATA: u64 = 1 << 2;
const RAW_BIT: u64 = 1 << 1;
const NAME: &[u8] = b"disk.data";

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

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

/// What `meta` varies: feature bits and header fields.
#[derive(Clone, Copy)]
struct Opt {
    incompat: u64,
    autoclear: u64,
    nb_snapshots: u32,
    backing: bool,
    name: bool,
}

const GOOD: Opt = Opt {
    incompat: EXT_DATA,
    autoclear: 0,
    nb_snapshots: 0,
    backing: false,
    name: true,
};

/// The metadata file: cluster 0 the header and its extensions, cluster 1 the L1 table (one entry), cluster 2 the L2
/// table with the entries given. Virtual size 64 clusters of 512 bytes (one L2 table of 64 entries).
fn meta(opt: Opt, l2: &[(usize, u64)]) -> Vec<u8> {
    let mut f = vec![0u8; 3 * CS];
    f[0..4].copy_from_slice(b"QFI\xfb");
    put32(&mut f, 4, 3);
    if opt.backing {
        put64(&mut f, 8, 0x1c0);
        put32(&mut f, 16, 3);
        f[0x1c0..0x1c3].copy_from_slice(b"bak");
    }
    put32(&mut f, 20, 9);
    put64(&mut f, 24, 64 * CS as u64);
    put32(&mut f, 36, 1);
    put64(&mut f, 40, CS as u64);
    put32(&mut f, 60, opt.nb_snapshots);
    if opt.nb_snapshots != 0 {
        put64(&mut f, 64, 2 * CS as u64);
    }
    put64(&mut f, 72, opt.incompat);
    put64(&mut f, 88, opt.autoclear);
    put32(&mut f, 96, 4);
    put32(&mut f, 100, 104);
    if opt.name {
        put32(&mut f, 104, 0x4441_5441);
        put32(&mut f, 108, NAME.len() as u32);
        f[112..112 + NAME.len()].copy_from_slice(NAME);
    }
    put64(&mut f, CS, (2 * CS as u64) | COPIED);
    for &(i, e) in l2 {
        put64(&mut f, 2 * CS + 8 * i, e);
    }
    f
}

/// The data file: guest cluster `i` is filled with `0x10 + i`, for 8 clusters.
fn data() -> Vec<u8> {
    (0..8usize).flat_map(|i| vec![0x10 + i as u8; CS]).collect()
}

fn guest(i: usize) -> u64 {
    (i * CS) as u64
}

fn read(img: &Image<Mem, Mem>, at: u64, n: usize) -> Result<Vec<u8>, Error> {
    let mut b = vec![0u8; n];
    img.read_at(at, &mut b)?;
    Ok(b)
}

/// L2 entries of a well-formed image: cluster 0 at host 0 (the copied bit alone), 3 at its own offset, 5 a zero
/// cluster that keeps its offset, 6 unallocated (entry 0), 7 allocated.
fn entries() -> Vec<(usize, u64)> {
    vec![
        (0, COPIED),
        (3, guest(3) | COPIED),
        (5, guest(5) | COPIED | 1),
        (7, guest(7) | COPIED),
    ]
}

fn open(opt: Opt, l2: &[(usize, u64)]) -> Result<Image<Mem, Mem>, Error> {
    Image::open_with_data_file(Mem(meta(opt, l2)), Mem(data()))
}

#[test]
fn guest_clusters_are_read_from_the_data_source() {
    let img = open(GOOD, &entries()).unwrap();
    assert!(img.header().has_external_data_file());
    assert!(!img.header().has_raw_external_data());
    // Guest offset 0 with host offset 0: the copied bit is what marks it allocated (`§11`).
    assert_eq!(
        img.map_cluster(0),
        Ok(ClusterKind::Standard { host_offset: 0 })
    );
    assert_eq!(read(&img, 0, CS).unwrap(), vec![0x10; CS]);
    assert_eq!(read(&img, guest(3), CS).unwrap(), vec![0x13; CS]);
    assert_eq!(read(&img, guest(7), CS).unwrap(), vec![0x17; CS]);
    // The zero flag wins over the data in the data file at that offset; an empty entry is zeros (no backing file).
    assert_eq!(img.map_cluster(guest(5)), Ok(ClusterKind::Zero));
    assert_eq!(read(&img, guest(5), CS).unwrap(), vec![0; CS]);
    assert_eq!(img.map_cluster(guest(6)), Ok(ClusterKind::Unallocated));
    assert_eq!(read(&img, guest(6), CS).unwrap(), vec![0; CS]);
    // A read across a cluster boundary and across an unallocated one.
    let mut want = vec![0x13; CS / 2];
    want.extend(vec![0u8; CS]);
    want.extend(vec![0u8; CS / 2]);
    assert_eq!(read(&img, guest(3) + (CS / 2) as u64, 2 * CS).unwrap(), {
        let mut w = vec![0x13; CS / 2];
        w.extend(vec![0u8; CS / 2]); // guest cluster 4 is unallocated
        w.extend(vec![0u8; CS]); // guest cluster 5 is zero
        w.truncate(2 * CS);
        w
    });
    assert_eq!(want.len(), 2 * CS);
}

#[test]
fn metadata_is_not_consulted_in_the_data_source() {
    // The same L2 entry reads the data file's bytes, not the metadata file's cluster at that offset.
    let img = open(GOOD, &entries()).unwrap();
    let m = meta(GOOD, &entries());
    assert_ne!(&m[CS..2 * CS], &read(&img, guest(1), CS).unwrap()[..]);
    assert_eq!(read(&img, guest(7), 1).unwrap(), [0x17]);
}

#[test]
fn raw_external_data_bit_still_follows_the_l2_table() {
    // `qemu-img` consults L2 even with the raw bit: an unallocated entry reads zeros whatever the data file holds
    // (checked against qemu-img 11.1.4 in tests/oracle_datafile.rs).
    let opt = Opt {
        autoclear: RAW_BIT,
        ..GOOD
    };
    let img = open(opt, &entries()).unwrap();
    assert!(img.header().has_raw_external_data());
    assert_eq!(read(&img, guest(2), CS).unwrap(), vec![0; CS]);
    assert_eq!(read(&img, guest(3), CS).unwrap(), vec![0x13; CS]);
}

#[test]
fn open_refuses_with_a_named_error_that_says_a_data_source_is_needed() {
    let m = meta(GOOD, &entries());
    match Image::open(Mem(m)) {
        Err(Error::Unsupported(what)) => {
            assert!(what.contains("external data file"), "{what}");
            assert!(what.contains("open_with_data_file"), "{what}");
        }
        other => panic!("expected Unsupported, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn header_parse_accepts_the_bit_and_names_the_file() {
    let m = meta(GOOD, &entries());
    let h = Header::parse(&m[..]).unwrap();
    assert!(h.has_external_data_file());
    assert_eq!(
        external_data_file_name(&m[..], &h).unwrap().as_deref(),
        Some(NAME)
    );
    assert_eq!(
        Extensions::parse(&m[..], &h)
            .unwrap()
            .external_data_file
            .as_deref(),
        Some(NAME)
    );
    // The name is optional ("may be present").
    let m = meta(
        Opt {
            name: false,
            ..GOOD
        },
        &[],
    );
    let h = Header::parse(&m[..]).unwrap();
    assert_eq!(external_data_file_name(&m[..], &h).unwrap(), None);
}

#[test]
fn an_image_without_a_data_file_refuses_a_data_source() {
    let opt = Opt {
        incompat: 0,
        name: false,
        ..GOOD
    };
    let r = Image::open_with_data_file(Mem(meta(opt, &[])), Mem(data()));
    assert!(matches!(r, Err(Error::Unsupported(m)) if m.contains("no external data file")));
    // And `open` still reads it, with the default data source type.
    let img: Image<Mem> = Image::open(Mem(meta(opt, &[]))).unwrap();
    assert_eq!(img.map_cluster(0), Ok(ClusterKind::Unallocated));
    let _: Option<NoDataFile> = None;
}

#[test]
fn from_parts_without_a_data_source_cannot_read_but_can_map() {
    let m = meta(GOOD, &entries());
    let h = Header::parse(&m[..]).unwrap();
    let img = Image::from_parts(Mem(m), h);
    assert_eq!(
        img.map_cluster(guest(3)),
        Ok(ClusterKind::Standard {
            host_offset: guest(3)
        })
    );
    let mut b = [0u8; 4];
    assert!(matches!(
        img.read_at(guest(3), &mut b),
        Err(Error::Unsupported(m)) if m.contains("data source")
    ));
    // Unallocated and zero clusters need no data file.
    img.read_at(guest(6), &mut b).unwrap();
}

#[test]
fn an_offset_that_differs_from_the_guest_offset_is_malformed() {
    // `§1` bit 2: "The offset field in the Standard Cluster Descriptor must match the guest offset".
    for bad in [guest(4), guest(1), guest(3) + 512 * 8] {
        let img = open(GOOD, &[(3, bad | COPIED)]).unwrap();
        assert!(
            matches!(img.map_cluster(guest(3)), Err(Error::Malformed(m)) if m.contains("guest offset")),
            "{bad:#x}"
        );
        assert!(read(&img, guest(3), 1).is_err());
    }
    // Offset 0 with the copied bit is guest cluster 0 only.
    let img = open(GOOD, &[(3, COPIED)]).unwrap();
    assert!(matches!(
        img.map_cluster(guest(3)),
        Err(Error::Malformed(_))
    ));
    // A zero cluster's offset is not read, so it need not match.
    let img = open(GOOD, &[(3, guest(1) | COPIED | 1)]).unwrap();
    assert_eq!(img.map_cluster(guest(3)), Ok(ClusterKind::Zero));
}

#[test]
fn the_cluster_must_start_inside_the_data_source() {
    // Guest cluster 8 starts at the end of the 8-cluster data file; a cluster cut short reads zeros past the end.
    let img = open(GOOD, &[(8, guest(8) | COPIED)]).unwrap();
    assert!(matches!(
        img.map_cluster(guest(8)),
        Err(Error::Malformed(_))
    ));
    let short = Image::open_with_data_file(
        Mem(meta(GOOD, &[(7, guest(7) | COPIED)])),
        Mem(data()[..7 * CS + 100].to_vec()),
    )
    .unwrap();
    let got = read(&short, guest(7), CS).unwrap();
    assert_eq!(&got[..100], &[0x17; 100][..]);
    assert_eq!(&got[100..], &vec![0u8; CS - 100][..]);
    // The metadata file's own length is irrelevant: a descriptor past it but inside the data file reads.
    assert!(meta(GOOD, &[]).len() < 7 * CS);
    let img = open(GOOD, &[(7, guest(7) | COPIED)]).unwrap();
    assert_eq!(read(&img, guest(7), 1).unwrap(), [0x17]);
}

#[test]
fn compressed_clusters_and_snapshots_are_refused() {
    // `§1` bit 2: "neither compressed clusters nor internal snapshots are supported".
    let img = open(GOOD, &[(1, COMPRESSED | guest(1))]).unwrap();
    assert!(matches!(
        img.map_cluster(guest(1)),
        Err(Error::Malformed(m)) if m.contains("compressed")
    ));
    let opt = Opt {
        nb_snapshots: 1,
        ..GOOD
    };
    let m = meta(opt, &[]);
    assert!(matches!(Header::parse(&m[..]), Err(Error::Malformed(m)) if m.contains("snapshots")));
}

#[test]
fn the_raw_bit_is_informational() {
    // `§1` autoclear bit 1 "may only be set" with the data file bit and "conflicts with backing files": constraints on
    // a writer. A reader takes the header as it is (autoclear bits never refuse an open).
    let alone = Opt {
        incompat: 0,
        autoclear: RAW_BIT,
        name: false,
        ..GOOD
    };
    let h = Header::parse(&meta(alone, &[])[..]).unwrap();
    assert!(h.has_raw_external_data() && !h.has_external_data_file());
    let backed = Opt {
        autoclear: RAW_BIT,
        backing: true,
        ..GOOD
    };
    let h = Header::parse(&meta(backed, &[])[..]).unwrap();
    assert!(h.has_raw_external_data() && h.has_external_data_file());
}

#[test]
fn hostile_l2_entries_fail_with_an_error() {
    // Every single-bit damage of one L2 entry and every offset: an error or a read, never a panic or a huge read.
    for bit in 0..64 {
        let e = guest(3) | COPIED ^ (1u64 << bit);
        let img = open(GOOD, &[(3, e)]).unwrap();
        let _ = img.map_cluster(guest(3));
        let mut b = [0u8; 600];
        let _ = img.read_at(guest(3), &mut b);
    }
    // A truncated metadata file and an empty data source.
    let m = meta(GOOD, &entries());
    for len in [0, 100, 600, 1100, 1500] {
        let _ = Image::open_with_data_file(Mem(m[..len].to_vec()), Mem(Vec::new()));
    }
    let img = Image::open_with_data_file(Mem(m), Mem(Vec::new())).unwrap();
    assert!(matches!(
        img.map_cluster(guest(3)),
        Err(Error::Malformed(_))
    ));
}

/// Extended L2 entries with an external data file: 16 KiB clusters, 128-bit entries, subcluster bitmap in the second
/// word (`§12`). Host offset 0 is the guest cluster 0 here too.
#[test]
fn extended_l2_entries_with_a_data_file() {
    const BIG: usize = 16384;
    let mut f = vec![0u8; 3 * BIG];
    f[0..4].copy_from_slice(b"QFI\xfb");
    put32(&mut f, 4, 3);
    put32(&mut f, 20, 14);
    put64(&mut f, 24, 64 * BIG as u64);
    put32(&mut f, 36, 1);
    put64(&mut f, 40, BIG as u64);
    put64(&mut f, 72, EXT_DATA | (1 << 4));
    put32(&mut f, 96, 4);
    put32(&mut f, 100, 104);
    put64(&mut f, BIG, (2 * BIG as u64) | COPIED);
    // Guest cluster 0: host 0, subclusters 0 and 1 allocated. Cluster 2: all allocated at its own offset.
    put64(&mut f, 2 * BIG, COPIED);
    put64(&mut f, 2 * BIG + 8, 0b11);
    put64(&mut f, 2 * BIG + 32, (2 * BIG) as u64 | COPIED);
    put64(&mut f, 2 * BIG + 40, u64::from(u32::MAX));
    let mut d = vec![0u8; 3 * BIG];
    d.iter_mut()
        .enumerate()
        .for_each(|(i, b)| *b = (i / 512) as u8 + 1);
    let img = Image::open_with_data_file(Mem(f), Mem(d.clone())).unwrap();
    let mut b = vec![0u8; 4 * 512];
    img.read_at(0, &mut b).unwrap();
    assert_eq!(&b[..1024], &d[..1024]); // subclusters 0 and 1
    assert!(b[1024..].iter().all(|&x| x == 0)); // 2 and 3 unallocated
    let mut b = vec![0u8; BIG];
    img.read_at(2 * BIG as u64, &mut b).unwrap();
    assert_eq!(b, d[2 * BIG..3 * BIG]);
}

//! `check::check` on an image with an external data file (`qemuspecs:qcow2@v11.1.4§1` bit 2, `§10`, `§11`): the data
//! file's clusters are not refcounted, so the check covers the metadata file alone. The oracle comparison against
//! `qemu-img check` is in `tests/oracle_datafile.rs`.

use crate::util::put64;
use qcowkit::check::check;

const CS: usize = 512;
const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;

/// Metadata of an image with an external data file: cluster 0 header, 1 refcount table, 2 refcount block, 3 L1, 4 L2;
/// each has a refcount of 1. Virtual size 64 clusters; `l2` are the entries of the one L2 table.
fn image(l2: &[(usize, u64)]) -> Vec<u8> {
    let mut f = vec![0u8; 5 * CS];
    f[0..4].copy_from_slice(b"QFI\xfb");
    f[4..8].copy_from_slice(&3u32.to_be_bytes());
    f[20..24].copy_from_slice(&9u32.to_be_bytes());
    put64(&mut f, 24, 64 * CS as u64);
    f[36..40].copy_from_slice(&1u32.to_be_bytes());
    put64(&mut f, 40, 3 * CS as u64);
    put64(&mut f, 48, CS as u64);
    f[56..60].copy_from_slice(&1u32.to_be_bytes());
    put64(&mut f, 72, 1 << 2);
    f[96..100].copy_from_slice(&4u32.to_be_bytes());
    f[100..104].copy_from_slice(&104u32.to_be_bytes());
    put64(&mut f, CS as u64, 2 * CS as u64);
    for c in 0..5 {
        f[2 * CS + 2 * c + 1] = 1;
    }
    put64(&mut f, 3 * CS as u64, (4 * CS as u64) | COPIED);
    for &(i, e) in l2 {
        put64(&mut f, (4 * CS + 8 * i) as u64, e);
    }
    f
}

fn guest(i: usize) -> u64 {
    (i * CS) as u64
}

#[test]
fn a_clean_image_with_a_data_file_is_clean() {
    let img = image(&[
        (0, COPIED),
        (3, guest(3) | COPIED),
        (9, guest(9) | COPIED),
        (5, guest(5) | COPIED | 1), // a zero cluster keeps its offset
        (6, 1),                     // a zero cluster that has none
    ]);
    let r = check(&img[..]).unwrap();
    assert!(r.is_clean(), "{r:?}");
    // The data file's clusters are not in this file: three data clusters, none of them a reference into it.
    assert_eq!(r.data_clusters, 3);
    assert_eq!(r.host_clusters, 5);
    assert_eq!(r.referenced_clusters, 5);
    assert_eq!(r.allocated_clusters, 5);
}

#[test]
fn an_offset_that_is_not_the_guest_offset_is_a_corruption() {
    for (i, bad) in [
        (3usize, guest(4)),
        (3, guest(3) + 4096),
        (3, COPIED),
        (0, guest(1)),
    ] {
        let img = image(&[(i, bad | COPIED)]);
        let r = check(&img[..]).unwrap();
        assert_eq!((r.corruptions, r.leaks), (1, 0), "{i} {bad:#x}: {r:?}");
    }
}

#[test]
fn a_compressed_descriptor_is_a_corruption() {
    let img = image(&[(3, COMPRESSED | guest(3))]);
    let r = check(&img[..]).unwrap();
    assert_eq!((r.corruptions, r.compressed_clusters), (1, 0), "{r:?}");
}

#[test]
fn data_file_offsets_do_not_reach_into_the_metadata_file() {
    // An L2 entry that names a cluster of the metadata file is, with a data file, an offset into the data file: the
    // header cluster is not "claimed twice". Guest cluster 0 at offset 0 is exactly such an entry in the clean case.
    let img = image(&[
        (0, COPIED),
        (1, guest(1) | COPIED),
        (2, guest(2) | COPIED),
        (4, guest(4) | COPIED),
    ]);
    let r = check(&img[..]).unwrap();
    assert!(r.is_clean(), "{r:?}");
    assert_eq!(r.data_clusters, 4);
}

#[test]
fn a_wrong_refcount_of_a_metadata_cluster_is_still_found() {
    let mut img = image(&[(3, guest(3) | COPIED)]);
    img[2 * CS + 2 * 4 + 1] = 0; // the L2 table's refcount
    let r = check(&img[..]).unwrap();
    assert!(r.corruptions >= 1, "{r:?}");
    let mut img = image(&[]);
    img[2 * CS + 2 * 4 + 1] = 2;
    assert_eq!(check(&img[..]).unwrap().leaks, 1);
}

#[test]
fn hostile_data_file_images_do_not_panic() {
    let img = image(&[(0, COPIED), (3, guest(3) | COPIED)]);
    for at in 0..2 * CS {
        for v in [0u8, 1, 0x80, 0xff] {
            let mut m = img.clone();
            m[at] = v;
            let _ = check(&m[..]);
        }
    }
}

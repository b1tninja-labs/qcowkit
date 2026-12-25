//! `check::check` on an image with an internal snapshot (`qemuspecs:qcow2@v11.1.4§13`, `§10`). The image is the
//! writer's output with a snapshot taken by hand the way `§13` describes it: the L1 table is copied, the refcount of
//! every L2 table and data cluster reachable from it goes up by one, and a later write to the live image copies one L2
//! table, so the old one is left to the snapshot alone.

use crate::util::{
    bytes, convert_image, get64, header, host_of, l1_at, l2_at, put64, raw, refcount16,
    set_refcount16,
};
use qcowkit::check::{Report, check};
use qcowkit::{Image, Options};

const CS: u64 = 512;
const COPIED: u64 = 1 << 63;
const OFFSET: u64 = 0x00ff_ffff_ffff_fe00;

fn extend(img: &mut Vec<u8>, clusters: u64) -> u64 {
    let first = img.len() as u64 / CS;
    img.resize(img.len() + (clusters * CS) as usize, 0);
    first
}

/// 200 guest clusters with data in 0, 3 and 100 (L2 tables for L1[0] and L1[1]); then one snapshot, and then guest
/// cluster 3 is overwritten in the live image. The snapshot's name is 600 bytes, so its table spans two clusters. With
/// `stale_copied` the inactive tables (the snapshot's L1 table and the L2 table only it uses) keep copied bits that
/// are not true, which `§13` allows ("doesn't need to be accurate in inactive L1 tables").
fn snapshotted(stale_copied: bool) -> Vec<u8> {
    let mut img = convert_image(&raw(CS as usize, 200, &[0, 3, 100]), &Options::new(9));
    let h = header(&img);
    let l1_entries = u64::from(h.l1_size);
    let l1_off = h.l1_table_offset;
    let n = img.len() as u64 / CS;
    // New clusters: the snapshot's L1 table, the snapshot table, the live copy of L1[0]'s L2 table, new data.
    let first = extend(&mut img, 5);
    let (snap_l1, snap_tab, snap_tab2, new_l2, new_data) =
        (first, first + 1, first + 2, first + 3, first + 4);
    assert!(
        n + 5 <= CS * 8 / 16,
        "the refcount block must cover the new clusters"
    );

    // The snapshot's L1 table: the L1 entries with the copied bits cleared (`§13`: not accurate in inactive tables).
    let mut data_clusters = Vec::new();
    let mut l2_tables = Vec::new();
    for i in 0..l1_entries {
        let e = get64(&img, l1_off + 8 * i);
        put64(&mut img, snap_l1 * CS + 8 * i, e & !COPIED);
        if e & OFFSET != 0 {
            l2_tables.push(e & OFFSET);
        }
    }
    // Every reachable L2 table and data cluster gains the snapshot's reference; the copied bits go (`§11`: the bit
    // means "refcount exactly one").
    for &l2 in &l2_tables {
        for j in 0..CS / 8 {
            let e = get64(&img, l2 + 8 * j);
            if e & OFFSET != 0 {
                data_clusters.push(e & OFFSET);
            }
            put64(&mut img, l2 + 8 * j, e & !COPIED);
        }
        let c = l2 / CS;
        let r = refcount16(&img, c) + 1;
        set_refcount16(&mut img, c, r);
    }
    for &d in &data_clusters {
        let c = d / CS;
        let r = refcount16(&img, c) + 1;
        set_refcount16(&mut img, c, r);
    }
    for i in 0..l1_entries {
        let e = get64(&img, l1_off + 8 * i);
        put64(&mut img, l1_off + 8 * i, e & !COPIED);
    }
    set_refcount16(&mut img, snap_l1, 1);
    set_refcount16(&mut img, snap_tab, 1);
    set_refcount16(&mut img, snap_tab2, 1);

    // The snapshot table: one entry.
    let mut e = Vec::new();
    e.extend_from_slice(&(snap_l1 * CS).to_be_bytes());
    e.extend_from_slice(&h.l1_size.to_be_bytes());
    e.extend_from_slice(&1u16.to_be_bytes());
    e.extend_from_slice(&600u16.to_be_bytes());
    e.extend_from_slice(&[0; 4 + 4 + 8 + 4]); // date, nanoseconds, vm clock, 32-bit vm state size
    e.extend_from_slice(&24u32.to_be_bytes());
    e.extend_from_slice(&0u64.to_be_bytes());
    e.extend_from_slice(&h.size.to_be_bytes());
    e.extend_from_slice(&u64::MAX.to_be_bytes());
    e.extend_from_slice(b"1");
    e.extend_from_slice(&[b's'; 600]);
    while e.len() % 8 != 0 {
        e.push(0);
    }
    let at = (snap_tab * CS) as usize;
    img[at..at + e.len()].copy_from_slice(&e);
    img[60..64].copy_from_slice(&1u32.to_be_bytes());
    img[64..72].copy_from_slice(&(snap_tab * CS).to_be_bytes());

    // A write to guest cluster 3 in the live image: L1[0]'s L2 table is copied (the old one keeps only the snapshot's
    // reference), the entry for cluster 3 names fresh data (the old data keeps only the snapshot's reference).
    let old_l2 = l2_tables[0];
    let old_data = host_of(&img, 3);
    let copy: Vec<u8> = img[old_l2 as usize..(old_l2 + CS) as usize].to_vec();
    img[(new_l2 * CS) as usize..((new_l2 + 1) * CS) as usize].copy_from_slice(&copy);
    put64(&mut img, l1_off, (new_l2 * CS) | COPIED);
    put64(&mut img, new_l2 * CS + 8 * 3, (new_data * CS) | COPIED);
    img[(new_data * CS) as usize..((new_data + 1) * CS) as usize]
        .copy_from_slice(&bytes(99, CS as usize));
    set_refcount16(&mut img, old_l2 / CS, 1);
    set_refcount16(&mut img, new_l2, 1);
    set_refcount16(&mut img, new_data, 1);
    set_refcount16(&mut img, old_data / CS, 1);
    if stale_copied {
        for i in 0..l1_entries {
            let e = get64(&img, snap_l1 * CS + 8 * i);
            if e != 0 {
                put64(&mut img, snap_l1 * CS + 8 * i, e | COPIED);
            }
        }
        for j in 0..CS / 8 {
            let e = get64(&img, old_l2 + 8 * j);
            if e != 0 {
                put64(&mut img, old_l2 + 8 * j, e | COPIED);
            }
        }
    }
    img
}

fn report(img: &[u8]) -> Report {
    check(img).unwrap()
}

#[test]
fn the_builder_gives_the_images_it_claims() {
    let img = snapshotted(false);
    assert_eq!(header(&img).nb_snapshots, 1);
    // The live view shows the new data for guest cluster 3 and the old for 0 and 100.
    let live = Image::open(&img[..]).unwrap();
    let mut buf = vec![0u8; 512];
    live.read_at(3 * CS, &mut buf).unwrap();
    assert_eq!(buf, bytes(99, 512));
    live.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, bytes(1, 512));
    assert_ne!(l1_at(&img, 0), 0);
    assert_ne!(l2_at(&img, 100), 0);
}

#[test]
fn an_image_with_a_snapshot_checks_clean() {
    let img = snapshotted(false);
    let r = report(&img);
    assert!(r.is_clean(), "{r:?}");
    // The live view maps three data clusters: guest 0 and 100 (shared with the snapshot) and the new cluster 3.
    assert_eq!(r.data_clusters, 3, "{r:?}");
    // Every cluster of the file is referenced, the snapshot's table and L1 table and the data only it reaches included.
    assert_eq!(r.referenced_clusters, r.host_clusters, "{r:?}");
}

#[test]
fn copied_bits_in_inactive_tables_are_not_checked() {
    let img = snapshotted(true);
    let r = report(&img);
    assert!(r.is_clean(), "{r:?}");
    assert_eq!(r.data_clusters, 3, "{r:?}");
}

#[test]
fn a_snapshot_reference_that_the_refcounts_miss_is_a_corruption() {
    // The data cluster the snapshot alone keeps (the overwritten guest cluster 3) has refcount 1; with 0 it is below
    // the references.
    let mut img = snapshotted(false);
    let l1 = get64(&img, get64(&img, 64)) & OFFSET; // first snapshot entry's L1 table offset
    let old_l2 = get64(&img, l1) & OFFSET;
    let old_data = get64(&img, old_l2 + 8 * 3) & OFFSET;
    assert_eq!(refcount16(&img, old_data / CS), 1);
    set_refcount16(&mut img, old_data / CS, 0);
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (1, 0), "{r:?}");
}

#[test]
fn a_shared_l2_table_that_the_refcounts_count_once_is_a_corruption() {
    // L1[1]'s L2 table is shared by the live image and the snapshot: its refcount is 2.
    let mut img = snapshotted(false);
    let shared = get64(&img, l1_at(&img, 1)) & OFFSET;
    assert_eq!(refcount16(&img, shared / CS), 2);
    set_refcount16(&mut img, shared / CS, 1);
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (1, 0), "{r:?}");
}

#[test]
fn the_snapshot_table_and_its_l1_table_are_referenced() {
    // Without a refcount the snapshot table's cluster is a corruption, and with refcount 2 a leak.
    let img = snapshotted(false);
    let tab = get64(&img, 64) / CS;
    let mut a = img.clone();
    set_refcount16(&mut a, tab, 0);
    assert_eq!(report(&a).corruptions, 1, "{:?}", report(&a));
    let mut b = img;
    set_refcount16(&mut b, tab, 2);
    let r = report(&b);
    assert_eq!((r.corruptions, r.leaks), (0, 1), "{r:?}");
}

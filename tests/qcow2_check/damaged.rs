//! Hand-damaged images: each one fault, and the counts it must produce.

use crate::util::{
    convert_image, get64, header, host_of, l1_at, l2_at, put64, raw, refcount16, set_refcount16,
};
use qcowkit::Options;
use qcowkit::check::{Report, check};

/// 200 guest clusters of 512 bytes, data in 0, 3 and 100: two L2 tables (64 entries each), three data clusters.
fn base() -> Vec<u8> {
    let img = convert_image(&raw(512, 200, &[0, 3, 100]), &Options::new(9));
    let r = check(&img[..]).unwrap();
    assert!(r.is_clean(), "{r:?}");
    assert_eq!(r.data_clusters, 3);
    img
}

fn report(img: &[u8]) -> Report {
    check(img).unwrap()
}

#[test]
fn a_decremented_refcount_is_a_corruption() {
    let mut img = base();
    let c = host_of(&img, 3) / 512;
    assert_eq!(refcount16(&img, c), 1);
    set_refcount16(&mut img, c, 0);
    let r = report(&img);
    // Two findings, as in qemu-img: the refcount is below the references, and the copied bit says "exactly one".
    assert_eq!((r.corruptions, r.leaks), (2, 0), "{r:?}");
    assert_eq!(r.allocated_clusters, r.host_clusters - 1);
    assert_eq!(r.referenced_clusters, r.host_clusters);
}

#[test]
fn an_incremented_refcount_is_a_leak() {
    let mut img = base();
    let c = host_of(&img, 100) / 512;
    set_refcount16(&mut img, c, 2);
    let r = report(&img);
    // A leak, and the copied bit on a cluster whose refcount is 2 (qemu-img reports both).
    assert_eq!((r.corruptions, r.leaks), (1, 1), "{r:?}");
}

#[test]
fn a_refcount_for_an_unused_cluster_is_a_leak() {
    let mut img = base();
    // The tail clusters of the last refcount block's range hold 0; a cluster inside the file that nothing uses does too.
    // Free guest cluster 3 in its L2 entry: its host cluster is still counted but no longer referenced.
    let at = l2_at(&img, 3);
    put64(&mut img, at, 0);
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (0, 1), "{r:?}");
    assert_eq!(r.data_clusters, 2);
    assert_eq!(r.referenced_clusters, r.host_clusters - 1);
}

#[test]
fn a_refcount_past_the_end_of_the_file_is_a_leak() {
    let mut img = base();
    let h = header(&img);
    let per = 512 * 8 / 16;
    let n = img.len() as u64 / 512;
    assert!(n + 5 < per, "the first block covers clusters past the end");
    set_refcount16(&mut img, n + 5, 1);
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (0, 1), "{r:?}");
    let _ = h;
}

#[test]
fn an_l1_entry_past_the_end_of_the_file_is_a_corruption() {
    let mut img = base();
    let at = l1_at(&img, 0);
    let old = get64(&img, at);
    let past = (img.len() as u64 + 512 * 10) | (1 << 63);
    put64(&mut img, at, past);
    let r = report(&img);
    // The dangling reference is one corruption; the L2 table and the data it held are no longer referenced (two data
    // clusters: guest clusters 0 and 3), so their refcounts are leaks.
    assert_eq!(r.corruptions, 1, "{r:?} (old entry {old:#x})");
    assert_eq!(r.leaks, 3, "{r:?}");
}

#[test]
fn two_l1_entries_sharing_an_l2_table_are_a_corruption() {
    let mut img = base();
    let first = get64(&img, l1_at(&img, 0));
    let second_old = get64(&img, l1_at(&img, 1));
    assert_ne!(second_old, 0);
    let at = l1_at(&img, 1);
    put64(&mut img, at, first);
    let r = report(&img);
    // One corruption for the second claim; the table it replaced and its data cluster are leaks.
    assert_eq!((r.corruptions, r.leaks), (1, 2), "{r:?}");
}

#[test]
fn a_misaligned_l2_entry_is_a_corruption() {
    // Reserved bit (bit 1) with 512-byte clusters.
    let mut img = base();
    let at = l2_at(&img, 3);
    let v = get64(&img, at);
    put64(&mut img, at, v | 2);
    let r = report(&img);
    // One finding; the offset is still followed, so the cluster is referenced and not also a leak.
    assert_eq!((r.corruptions, r.leaks), (1, 0), "{r:?}");
    // A host offset that is not cluster aligned with 4 KiB clusters (bit 9 set is a valid offset bit but misaligned).
    let cs = 4096usize;
    let mut img = convert_image(&raw(cs, 4, &[1]), &Options::new(12));
    let at = l2_at(&img, 1);
    let v = get64(&img, at);
    put64(&mut img, at, v | (1 << 9));
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (1, 1), "{r:?}");
}

#[test]
fn reserved_bits_in_an_l1_entry_are_a_corruption() {
    let mut img = base();
    let at = l1_at(&img, 1);
    let v = get64(&img, at);
    put64(&mut img, at, v | (1 << 57));
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (1, 0), "{r:?}");
}

#[test]
fn a_truncated_file_is_reported() {
    let img = base();
    // Cut the last cluster (guest cluster 100's data) off.
    let cut = &img[..img.len() - 512];
    let r = report(cut);
    // The L2 entry points past the end (one corruption) and the refcount block still counts the missing cluster (a leak).
    assert_eq!((r.corruptions, r.leaks), (1, 1), "{r:?}");
    // Cut into the refcount blocks: a table whose block is not in the file.
    let h = header(&img);
    let block = get64(&img, h.refcount_table_offset);
    let r = report(&img[..block as usize + 100]);
    assert!(r.corruptions >= 1, "{r:?}");
}

#[test]
fn a_shared_data_cluster_with_a_copied_bit_is_a_corruption() {
    let mut img = base();
    // Guest cluster 3 now points at guest cluster 0's host cluster; both entries have the copied bit.
    let h0 = host_of(&img, 0);
    let at = l2_at(&img, 3);
    let displaced = host_of(&img, 3) / 512;
    put64(&mut img, at, h0 | (1 << 63));
    // The refcount of the shared cluster is raised to 2 as a snapshot-style sharer would; the copied bit then lies.
    set_refcount16(&mut img, h0 / 512, 2);
    let r = report(&img);
    assert_eq!(r.corruptions, 1, "{r:?}");
    assert_eq!(
        r.leaks, 1,
        "the displaced cluster {displaced} is a leak: {r:?}"
    );
}

#[test]
fn a_sharer_without_the_refcount_is_a_corruption() {
    let mut img = base();
    let h0 = host_of(&img, 0);
    let at = l2_at(&img, 3);
    put64(&mut img, at, h0 | (1 << 63));
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (1, 1), "{r:?}");
}

#[test]
fn a_refcount_block_named_twice_is_a_corruption() {
    // 64-bit refcounts in 512-byte clusters; the image is small, so one block, named twice.
    let mut o = Options::new(9);
    o.refcount_order = 6;
    let mut img = convert_image(&raw(512, 200, &[0, 3, 100]), &o);
    let h = header(&img);
    let first = get64(&img, h.refcount_table_offset);
    put64(&mut img, h.refcount_table_offset + 8, first);
    let r = report(&img);
    // The second claim is the one corruption; the block is read once and covers everything.
    assert_eq!((r.corruptions, r.leaks), (1, 0), "{r:?}");
}

#[test]
fn the_dirty_bit_is_reported() {
    let mut img = base();
    img[79] |= 1;
    let r = report(&img);
    assert!(r.dirty);
    assert!(r.is_clean(), "{r:?}");
}

/// `§11`: a compressed descriptor with 512-byte clusters (`x = 61`) naming the sector at `host`, `extra` further sectors.
fn compressed(host: u64, extra: u64) -> u64 {
    (1 << 62) | (extra << 61) | host
}

#[test]
fn a_compressed_cluster_references_the_host_cluster_it_spans() {
    let mut img = base();
    // Guest cluster 3's host cluster, reinterpreted as the one sector of a compressed cluster: the same reference.
    let host = host_of(&img, 3);
    let at = l2_at(&img, 3);
    put64(&mut img, at, compressed(host, 0));
    let r = report(&img);
    assert!(r.is_clean(), "{r:?}");
    assert_eq!((r.compressed_clusters, r.data_clusters), (1, 2), "{r:?}");
    assert_eq!(r.referenced_clusters, r.host_clusters);
    // An offset inside the sector is the same cluster.
    put64(&mut img, at, compressed(host + 300, 0));
    let r = report(&img);
    assert!(r.is_clean(), "{r:?}");
}

#[test]
fn a_compressed_cluster_may_not_carry_the_copied_bit() {
    let mut img = base();
    let host = host_of(&img, 3);
    let at = l2_at(&img, 3);
    put64(&mut img, at, (1 << 63) | compressed(host, 0));
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (1, 0), "{r:?}");
    assert_eq!(r.compressed_clusters, 1);
}

#[test]
fn a_compressed_cluster_counts_every_cluster_its_sectors_reach() {
    let mut img = base();
    // Guest clusters 0 and 3 are written one after the other, so their host clusters are neighbours.
    let (a, b) = (host_of(&img, 0), host_of(&img, 3));
    assert_eq!(b, a + 512, "the layout the test relies on");
    // Guest cluster 0 becomes a compressed cluster of two sectors: it now references cluster b as well, which guest
    // cluster 3 also references, so b has two references and a refcount of 1.
    let at = l2_at(&img, 0);
    put64(&mut img, at, compressed(a, 1));
    let r = report(&img);
    assert_eq!(r.compressed_clusters, 1);
    assert!(r.corruptions >= 1, "{r:?}");
    // Make the second sector the refcount-2 cluster: no corruption on b's refcount.
    let c = b / 512;
    set_refcount16(&mut img, c, 2);
    let r = report(&img);
    assert_eq!(r.leaks, 0, "{r:?}");
}

#[test]
fn a_compressed_offset_above_bit_55_is_a_corruption() {
    // 512-byte clusters: x = 61, so bits 56-60 of the descriptor are offset bits that must be 0.
    let mut img = base();
    let at = l2_at(&img, 3);
    let host = host_of(&img, 3);
    put64(&mut img, at, (1 << 62) | (1 << 58) | host);
    let r = report(&img);
    assert!(r.corruptions >= 1, "{r:?}");
    assert_eq!(r.compressed_clusters, 0, "{r:?}");
}

#[test]
fn a_zero_flag_in_a_version_2_image_is_a_corruption() {
    let mut img = base();
    // Turn the image into version 2 (the header is then 72 bytes; refcount_order is 4 as it already is).
    img[7] = 2;
    let at = l2_at(&img, 3);
    put64(&mut img, at, 1);
    let r = report(&img);
    assert_eq!(r.corruptions, 1, "{r:?}");
}

#[test]
fn clusters_no_refcount_block_covers_are_corruptions() {
    let mut img = base();
    let h = header(&img);
    // The refcount table loses its only entry: nothing covers any cluster; the block itself is no longer referenced.
    put64(&mut img, h.refcount_table_offset, 0);
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (r.host_clusters - 1, 0), "{r:?}");
    assert_eq!(r.allocated_clusters, 0);
}

#[test]
fn host_offset_zero_with_the_copied_bit_is_a_corruption() {
    let mut img = base();
    let at = l2_at(&img, 3);
    put64(&mut img, at, 1 << 63);
    let r = report(&img);
    // The entry is one finding; the cluster it used to map is a leak.
    assert_eq!((r.corruptions, r.leaks), (1, 1), "{r:?}");
}

#[test]
fn a_data_entry_that_names_metadata_is_a_corruption() {
    let mut img = base();
    let h = header(&img);
    let at = l2_at(&img, 3);
    put64(&mut img, at, h.l1_table_offset | (1 << 63));
    // Were the L1 cluster also counted as data its refcount would have to be 2; it stays 1, and the finding is the
    // overlap itself (refcount 2 below would then be a leak, which only the overlap rule makes one).
    set_refcount16(&mut img, h.l1_table_offset / 512, 2);
    let r = report(&img);
    assert_eq!((r.corruptions, r.leaks), (1, 2), "{r:?}");
}

#[test]
fn a_zero_cluster_that_keeps_its_host_cluster_is_referenced_but_not_data() {
    let mut img = base();
    let at = l2_at(&img, 3);
    let e = get64(&img, at);
    put64(&mut img, at, e | 1);
    let r = report(&img);
    assert!(r.is_clean(), "{r:?}");
    assert_eq!(r.data_clusters, 2);
}

#[test]
fn an_l2_table_cut_short_by_the_end_of_the_file() {
    let img = base();
    let second = get64(&img, l1_at(&img, 1)) & 0x00ff_ffff_ffff_fe00;
    let r = report(&img[..second as usize + 100]);
    assert_eq!(r.host_clusters, second / 512 + 1);
    // One corruption for the short table, two for the data entries of the first table that now point past the end.
    assert_eq!(r.corruptions, 3, "{r:?}");
}

#[test]
fn a_refcount_block_cut_short_by_the_end_of_the_file() {
    let img = base();
    let h = header(&img);
    let block = get64(&img, h.refcount_table_offset);
    let r = report(&img[..block as usize + 100]);
    // Three clusters are in the file: header, refcount table and the cut block. The block is one corruption, the L1
    // table lies past the end (a second), nothing is walked from it, and the three clusters are covered by no readable
    // block (three more).
    assert_eq!(r.host_clusters, block / 512 + 1);
    assert_eq!(r.corruptions, 1 + 1 + 3, "{r:?}");
}

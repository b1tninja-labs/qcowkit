//! Byte encoders for `qcow2.write`: the inverse of `Header::parse` and of the table-entry decoding in `mapping`.

use crate::{Error, Header};

/// Lines 19-20: the magic string `QFI\xfb`.
const MAGIC: [u8; 4] = [b'Q', b'F', b'I', 0xfb];
/// Lines 22-23: the version this release writes.
const VERSION: u32 = 3;
/// Lines 184-188: the header length this release writes, through `header_length` and with no additional fields.
const HEADER_LEN: u32 = 104;
/// Lines 38-41 (at least 9) and 43-45 (the 2 MB limit, `1 << 21`): the cluster sizes `Header::parse` accepts.
const MIN_CLUSTER_BITS: u32 = 9;
const MAX_CLUSTER_BITS: u32 = 21;
/// Lines 550-552 and 591-592: bits 9-55 hold the offset, so an offset must be below `1 << 56`.
const OFFSET_LIMIT: u64 = 1 << 56;
/// Lines 557 and 568-569: bit 63, "refcount is exactly one".
const COPIED: u64 = 1 << 63;

/// Encode a version 3 header (104 bytes, no additional fields, no extensions) from `h`. Fields that `h` leaves at the
/// refused features (feature masks, snapshots, encryption) must be zero; the encoder does not check them.
///
/// `version` is always written as 3 and `header_length` as 104 whatever `h` holds, and `compression_type` is not
/// written (it would sit at offset 104, which a 104 byte header does not have). Every other field is written from
/// `h` at its spec offset, big endian.
///
/// The result must parse back to `h` with `Header::parse` (given a source long enough for its clusters).
#[must_use]
pub fn header_v3(h: &Header) -> [u8; 104] {
    let mut b = [0u8; 104];
    // Lines 19-88: the fields common to versions 2 and 3, at the byte offsets the spec prints.
    b[0..4].copy_from_slice(&MAGIC);
    b[4..8].copy_from_slice(&VERSION.to_be_bytes());
    b[8..16].copy_from_slice(&h.backing_file_offset.to_be_bytes());
    b[16..20].copy_from_slice(&h.backing_file_size.to_be_bytes());
    b[20..24].copy_from_slice(&h.cluster_bits.to_be_bytes());
    b[24..32].copy_from_slice(&h.size.to_be_bytes());
    b[32..36].copy_from_slice(&h.crypt_method.to_be_bytes());
    b[36..40].copy_from_slice(&h.l1_size.to_be_bytes());
    b[40..48].copy_from_slice(&h.l1_table_offset.to_be_bytes());
    b[48..56].copy_from_slice(&h.refcount_table_offset.to_be_bytes());
    b[56..60].copy_from_slice(&h.refcount_table_clusters.to_be_bytes());
    b[60..64].copy_from_slice(&h.nb_snapshots.to_be_bytes());
    b[64..72].copy_from_slice(&h.snapshots_offset.to_be_bytes());
    // Lines 95-188: the version 3 fields through header_length.
    b[72..80].copy_from_slice(&h.incompatible_features.to_be_bytes());
    b[80..88].copy_from_slice(&h.compatible_features.to_be_bytes());
    b[88..96].copy_from_slice(&h.autoclear_features.to_be_bytes());
    b[96..100].copy_from_slice(&h.refcount_order.to_be_bytes());
    b[100..104].copy_from_slice(&HEADER_LEN.to_be_bytes());
    b
}

/// Check `cluster_bits` and that `offset` is nonzero, cluster aligned and below 2^56; the shared rule of the three
/// entry encoders (the refcount table entry has no upper limit below 2^64, see its own function).
fn check_offset(offset: u64, cluster_bits: u32, limit: u64) -> Result<(), Error> {
    if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Err(Error::Malformed("cluster_bits outside 9 to 21"));
    }
    if offset == 0 {
        return Err(Error::Malformed("offset is zero (means unallocated)"));
    }
    if offset & ((1u64 << cluster_bits) - 1) != 0 {
        return Err(Error::Malformed("offset not cluster aligned"));
    }
    if offset >= limit {
        return Err(Error::Malformed("offset does not fit bits 9-55"));
    }
    Ok(())
}

/// An L1 table entry for an L2 table at `l2_offset`, with the copied flag (bit 63) set because every cluster written
/// has a refcount of exactly 1. Cluster-aligned, below 2^56.
///
/// # Errors
/// [`Error::Malformed`] when `l2_offset` is zero, not cluster aligned or does not fit the offset field, or
/// `cluster_bits` is outside 9 to 21.
pub fn l1_entry(l2_offset: u64, cluster_bits: u32) -> Result<u64, Error> {
    // Lines 546-559: bits 9-55 the offset, bits 0-8 and 56-62 zero, bit 63 the refcount-one flag.
    check_offset(l2_offset, cluster_bits, OFFSET_LIMIT)?;
    Ok(l2_offset | COPIED)
}

/// An L2 table entry for a standard (uncompressed, non-zero-flag) cluster at `host_offset`, copied flag set.
///
/// # Errors
/// [`Error::Malformed`] when `host_offset` is zero, not cluster aligned or does not fit the offset field, or
/// `cluster_bits` is outside 9 to 21.
pub fn l2_entry(host_offset: u64, cluster_bits: u32) -> Result<u64, Error> {
    // Lines 561-597: bit 62 clear (standard), bit 63 set, standard descriptor bit 0 (zero flag) clear, bits 1-8 and
    // 56-61 zero, bits 9-55 the host cluster offset.
    check_offset(host_offset, cluster_bits, OFFSET_LIMIT)?;
    Ok(host_offset | COPIED)
}

/// An L2 table entry for a compressed cluster whose data starts at byte `host_offset` and spans `sectors` 512-byte
/// sectors (`qemuspecs:qcow2@v11.1.4§11`): bit 62 set, bit 63 (copied) clear, and with `x = 62 - (cluster_bits - 8)` the
/// offset in bits 0 to x-1 and the number of sectors beyond the one holding the offset in bits x to 61.
///
/// `host_offset` must be a multiple of 512, so that `sectors` is exactly the number of sectors the data occupies
/// (the descriptor counts from the sector holding the offset).
///
/// # Errors
/// [`Error::Malformed`] when `cluster_bits` is outside 9 to 21, `host_offset` is not a multiple of 512 or is zero,
/// `sectors` is zero or more than the field holds (`1 << (cluster_bits - 8)`); [`Error::TooLarge`] when the offset
/// does not fit in x bits or reaches 2^56.
pub fn compressed_entry(host_offset: u64, sectors: u64, cluster_bits: u32) -> Result<u64, Error> {
    if !(9..=21).contains(&cluster_bits) {
        return Err(Error::Malformed("cluster_bits"));
    }
    let x = 62 - (cluster_bits - 8);
    if host_offset == 0 || host_offset & 511 != 0 {
        return Err(Error::Malformed("compressed cluster offset"));
    }
    if host_offset >= 1 << x || host_offset >= OFFSET_LIMIT {
        return Err(Error::TooLarge("compressed cluster offset"));
    }
    if sectors == 0 || sectors > 1 << (62 - x) {
        return Err(Error::Malformed("compressed cluster sector count"));
    }
    Ok((1 << 62) | ((sectors - 1) << x) | host_offset)
}

/// A refcount table entry for a refcount block at `block_offset`.
///
/// # Errors
/// [`Error::Malformed`] when `block_offset` is zero or not cluster aligned, or `cluster_bits` is outside 9 to 21.
pub fn refcount_table_entry(block_offset: u64, cluster_bits: u32) -> Result<u64, Error> {
    // Lines 492-502: bits 0-8 reserved zero, bits 9-63 the offset, aligned; there is no flag bit, so the entry is the
    // offset itself and the limit is the full 64 bits (bits 9-63 are all offset).
    check_offset(block_offset, cluster_bits, u64::MAX)?;
    Ok(block_offset)
}

/// Fill one refcount block (`block.len()` is the cluster size, 16-bit big endian entries) for refcount block number
/// `block_index`: every cluster below `total_clusters` gets a refcount of 1, the rest 0.
///
/// A trailing odd byte of `block` is zeroed.
pub fn fill_refcount_block(block: &mut [u8], block_index: u64, total_clusters: u64) {
    // Lines 484-487: the cluster number of entry i is block_index * entries_per_block + i, with 16-bit entries here
    // (refcount_order 4, lines 177-181).
    let entries = (block.len() / 2) as u64;
    block.fill(0);
    // Saturating keeps the first cluster number beyond 2^64 from wrapping: such a block is wholly past the end.
    let first = block_index.saturating_mul(entries);
    let live = total_clusters.saturating_sub(first).min(entries);
    // live <= block.len() / 2, so it fits usize.
    let live = usize::try_from(live).unwrap_or(0);
    for e in block.chunks_exact_mut(2).take(live) {
        e.copy_from_slice(&1u16.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClusterKind, Image};
    use alloc::vec;
    use alloc::vec::Vec;

    const REAL: &[u8] = include_bytes!("../tests/oracle/recorded/v3-4k.qcow2");

    fn header(cluster_bits: u32, size: u64) -> Header {
        let cs = 1u64 << cluster_bits;
        Header {
            version: 3,
            backing_file_offset: 0,
            backing_file_size: 0,
            cluster_bits,
            size,
            crypt_method: 0,
            l1_size: 3,
            l1_table_offset: 3 * cs,
            refcount_table_offset: cs,
            refcount_table_clusters: 2,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: 104,
            compression_type: 0,
        }
    }

    #[test]
    fn header_round_trips_through_parse() {
        for bits in [9, 12, 16, 21] {
            for size in [0, 1, 65536, 1 << 30, (1 << 40) + 512] {
                let mut h = header(bits, size);
                h.refcount_order = bits % 7; // 0 to 6, all accepted by parse
                let bytes = header_v3(&h);
                let mut src = vec![0u8; 4096];
                src[..104].copy_from_slice(&bytes);
                assert_eq!(
                    Header::parse(&src[..]).unwrap(),
                    h,
                    "bits {bits} size {size}"
                );
            }
        }
    }

    #[test]
    fn header_fixes_version_and_length_and_writes_each_field_once() {
        let mut h = header(12, 0x1234_5678_9abc);
        h.version = 2; // ignored: always written as 3
        h.header_length = 112; // ignored: always written as 104
        h.backing_file_offset = 0x1111;
        h.backing_file_size = 7;
        h.l1_size = 0x0102_0304;
        h.compatible_features = 1;
        let b = header_v3(&h);
        assert_eq!(&b[..4], b"QFI\xfb");
        assert_eq!(&b[4..8], &[0, 0, 0, 3]);
        assert_eq!(&b[100..104], &[0, 0, 0, 104]);
        assert_eq!(&b[8..16], &0x1111u64.to_be_bytes());
        assert_eq!(&b[16..20], &7u32.to_be_bytes());
        assert_eq!(&b[36..40], &[1, 2, 3, 4]);
        assert_eq!(&b[80..88], &1u64.to_be_bytes());
        assert_eq!(&b[24..32], &0x1234_5678_9abcu64.to_be_bytes());
    }

    /// Everything in the first 104 bytes of the real image equals ours for the same fields, except bytes 100..104:
    /// qemu wrote `header_length` 112 (it adds the `compression_type` byte and padding, lines 218-237) where this
    /// release writes 104. All feature masks are zero in the real image too (lazy refcounts off), so nothing else
    /// differs.
    #[test]
    fn header_matches_the_real_qemu_image() {
        let real = Header::parse(REAL).unwrap();
        assert_eq!(real.header_length, 112);
        let mut h = real.clone();
        h.header_length = 104;
        let ours = header_v3(&h);
        assert_eq!(ours[..100], REAL[..100]);
        assert_eq!(&REAL[100..104], &112u32.to_be_bytes());
        assert_eq!(&ours[100..104], &104u32.to_be_bytes());
    }

    #[test]
    fn entries_match_the_real_image() {
        // Refcount table at 0x1000 holds 0x2000; L1 at 0x3000 holds 0x8000000000004000; L2 at 0x4000 entry 0 holds
        // 0x8000000000005000 (read from the recorded file with a hex dump).
        let rd = |at: usize| u64::from_be_bytes(REAL[at..at + 8].try_into().unwrap());
        assert_eq!(rd(0x1000), refcount_table_entry(0x2000, 12).unwrap());
        assert_eq!(rd(0x3000), l1_entry(0x4000, 12).unwrap());
        assert_eq!(rd(0x4000), l2_entry(0x5000, 12).unwrap());
        // Its refcount block: seven clusters, refcount 1 each.
        let mut blk = vec![0xffu8; 4096];
        fill_refcount_block(&mut blk, 0, 7);
        assert_eq!(&blk[..], &REAL[0x2000..0x3000]);
    }

    /// One L1 entry, one L2 table, two data clusters, built only with these encoders and read back by `mapping`.
    #[test]
    fn entries_decode_through_the_reader() {
        for bits in [9u32, 12, 16] {
            let cs = 1usize << bits;
            let mut img = vec![0u8; cs * 6];
            let (l1, l2, d0, d1) = (cs, 2 * cs, 3 * cs, 5 * cs); // cluster 1 L1, 2 L2, 3 d0, 4 gap, 5 d1
            img[l1..l1 + 8].copy_from_slice(&l1_entry(l2 as u64, bits).unwrap().to_be_bytes());
            img[l2..l2 + 8].copy_from_slice(&l2_entry(d0 as u64, bits).unwrap().to_be_bytes());
            img[l2 + 16..l2 + 24]
                .copy_from_slice(&l2_entry(d1 as u64, bits).unwrap().to_be_bytes());
            img[d0..d0 + 5].copy_from_slice(b"hello");
            img[d1..d1 + 5].copy_from_slice(b"world");
            let mut h = header(bits, (cs as u64) * 4);
            h.l1_size = 1;
            h.l1_table_offset = l1 as u64;
            let image = Image::from_parts(&img[..], h);
            assert_eq!(
                image.map_cluster(0).unwrap(),
                ClusterKind::Standard {
                    host_offset: d0 as u64
                }
            );
            assert_eq!(
                image.map_cluster(cs as u64).unwrap(),
                ClusterKind::Unallocated
            );
            assert_eq!(
                image.map_cluster(2 * cs as u64).unwrap(),
                ClusterKind::Standard {
                    host_offset: d1 as u64
                }
            );
            let mut buf = [0u8; 5];
            image.read_at(0, &mut buf).unwrap();
            assert_eq!(&buf, b"hello");
            image.read_at(2 * cs as u64, &mut buf).unwrap();
            assert_eq!(&buf, b"world");
        }
    }

    #[test]
    fn entry_rejections() {
        type Enc = fn(u64, u32) -> Result<u64, Error>;
        let encs: [(Enc, u64); 3] = [
            (l1_entry, 1 << 56),
            (l2_entry, 1 << 56),
            (refcount_table_entry, 0),
        ];
        for (enc, first_bad) in encs {
            assert!(enc(4096, 12).is_ok());
            assert!(matches!(enc(0, 12), Err(Error::Malformed(_))), "zero");
            assert!(
                matches!(enc(4096 + 512, 12), Err(Error::Malformed(_))),
                "unaligned"
            );
            assert!(
                matches!(enc(1, 12), Err(Error::Malformed(_))),
                "unaligned 1"
            );
            assert!(matches!(enc(4096, 8), Err(Error::Malformed(_))), "bits 8");
            assert!(
                matches!(enc(1 << 22, 22), Err(Error::Malformed(_))),
                "bits 22"
            );
            assert!(matches!(enc(4096, 0), Err(Error::Malformed(_))), "bits 0");
            assert!(
                matches!(enc(4096, u32::MAX), Err(Error::Malformed(_))),
                "bits max"
            );
            assert!(enc(4096, 9).is_ok() && enc(1 << 21, 21).is_ok());
            if first_bad != 0 {
                assert!(
                    matches!(enc(first_bad, 12), Err(Error::Malformed(_))),
                    "bit 56"
                );
                assert!(
                    matches!(enc(1 << 63, 12), Err(Error::Malformed(_))),
                    "bit 63"
                );
                assert!(enc(first_bad - 4096, 12).is_ok(), "highest offset");
            }
        }
        // Refcount table entries use bits 9-63 (lines 496-498): a high offset is fine and carries no flag.
        assert_eq!(refcount_table_entry(1 << 63, 12), Ok(1 << 63));
        assert_eq!(refcount_table_entry(1 << 56, 12), Ok(1 << 56));
    }

    #[test]
    fn entry_flags() {
        assert_eq!(l1_entry(4096, 12), Ok((1 << 63) | 4096));
        assert_eq!(l2_entry(4096, 12), Ok((1 << 63) | 4096));
        assert_eq!(refcount_table_entry(4096, 12), Ok(4096));
        let max = (1u64 << 56) - 512;
        assert_eq!(l2_entry(max, 9), Ok((1 << 63) | max));
    }

    #[test]
    fn compressed_entries() {
        // 4 KiB clusters: x = 62 - 4 = 58; the sector count sits in bits 58 to 61 and holds count - 1.
        assert_eq!(compressed_entry(512, 1, 12), Ok((1 << 62) | 512));
        assert_eq!(
            compressed_entry(0x2200, 3, 12),
            Ok((1 << 62) | (2 << 58) | 0x2200)
        );
        // 64 KiB: x = 62 - 8 = 54, the field is 8 bits wide so 256 sectors fit and 257 do not.
        assert_eq!(
            compressed_entry(1 << 20, 256, 16),
            Ok((1 << 62) | (255 << 54) | (1 << 20))
        );
        assert!(matches!(
            compressed_entry(1 << 20, 257, 16),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            compressed_entry(1 << 20, 0, 16),
            Err(Error::Malformed(_))
        ));
        // 2 MiB: x = 62 - 13 = 49, so the offset must stay below 2^49 (spec §11).
        assert!(compressed_entry((1 << 49) - 512, 1, 21).is_ok());
        assert!(matches!(
            compressed_entry(1 << 49, 1, 21),
            Err(Error::TooLarge(_))
        ));
        for bad in [0u64, 1, 511, 513] {
            assert!(
                matches!(compressed_entry(bad, 1, 12), Err(Error::Malformed(_))),
                "{bad}"
            );
        }
        for bits in [0u32, 8, 22] {
            assert!(matches!(
                compressed_entry(512, 1, bits),
                Err(Error::Malformed(_))
            ));
        }
        // never the copied bit
        assert_eq!(compressed_entry(512, 1, 12).unwrap() >> 63, 0);
    }

    fn refs(block: &[u8]) -> Vec<u16> {
        block
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)]))
            .collect()
    }

    #[test]
    fn refcount_blocks() {
        // 512-byte block: 256 entries.
        let mut b = vec![0xaau8; 512];
        fill_refcount_block(&mut b, 0, 300); // first block full
        assert!(refs(&b).iter().all(|&r| r == 1));
        fill_refcount_block(&mut b, 1, 300); // last partial block: 44 live
        let r = refs(&b);
        assert!(r[..44].iter().all(|&x| x == 1) && r[44..].iter().all(|&x| x == 0));
        fill_refcount_block(&mut b, 2, 300); // wholly past the end
        assert!(b.iter().all(|&x| x == 0));
        fill_refcount_block(&mut b, 0, 3); // partial first block
        assert_eq!(&b[..8], &[0, 1, 0, 1, 0, 1, 0, 0]);
        fill_refcount_block(&mut b, 0, 0); // total_clusters 0
        assert!(b.iter().all(|&x| x == 0));
        fill_refcount_block(&mut b, 5, 256 * 5 + 256); // middle block exactly full
        assert!(refs(&b).iter().all(|&r| r == 1));
        fill_refcount_block(&mut b, 4, 256 * 5 + 256); // middle block, full
        assert!(refs(&b).iter().all(|&r| r == 1));
        fill_refcount_block(&mut b, 6, 256 * 5 + 256);
        assert!(b.iter().all(|&x| x == 0));
    }

    #[test]
    fn refcount_block_edges_never_panic() {
        let mut b = vec![0xffu8; 7]; // odd length: 3 entries, tail byte zeroed
        fill_refcount_block(&mut b, 0, 10);
        assert_eq!(b, [0, 1, 0, 1, 0, 1, 0]);
        let mut e: [u8; 0] = [];
        fill_refcount_block(&mut e, u64::MAX, u64::MAX);
        let mut one = [0xffu8; 1];
        fill_refcount_block(&mut one, 0, 5);
        assert_eq!(one, [0]);
        let mut b = vec![0xffu8; 512];
        fill_refcount_block(&mut b, u64::MAX, u64::MAX); // product overflows
        assert!(b.iter().all(|&x| x == 0));
        fill_refcount_block(&mut b, u64::MAX / 256, u64::MAX); // last addressable block, no overflow
        assert!(refs(&b).contains(&1));
        fill_refcount_block(&mut b, 0, u64::MAX); // everything live
        assert!(refs(&b).iter().all(|&r| r == 1));
    }
}

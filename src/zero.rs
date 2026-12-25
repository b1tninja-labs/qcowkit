//! Explicit zero clusters (`qcow2.write`; `qemuspecs:qcow2@v11.1.4§11`; line numbers below are those of `qcow2.rst` at v11.1.4): the zero flag of the standard
//! cluster descriptor, needed when a backing file exists (an unallocated cluster would read the backing file) or when a
//! caller wants zero clusters recorded rather than omitted.

use crate::Error;

/// Lines 580-587 (standard cluster descriptor): bit 0, "the cluster reads as all zeros".
const ZERO_FLAG: u64 = 1;
/// Lines 561-569 and 568: bit 63 of an L2 entry, "refcount exactly one" for a standard cluster.
const COPIED: u64 = 1 << 63;
/// Lines 589-592: the host cluster offset is bits 9-55, so an offset must be below `1 << 56`.
const OFFSET_LIMIT: u64 = 1 << 56;
/// Line 41 (at least 9) and lines 43-45 (the 2 MB limit): the cluster sizes `Header::parse` accepts.
const MIN_CLUSTER_BITS: u32 = 9;
const MAX_CLUSTER_BITS: u32 = 21;

/// An L2 table entry for a cluster that reads as all zeros: bit 0 (the zero flag) set, the copied flag (bit 63) set
/// only when a host cluster is allocated. With `host_offset` `None` no host cluster is allocated (offset 0, bit 63
/// clear); with `Some(offset)` the cluster is a preallocation at that cluster-aligned offset below 2^56.
///
/// `None` gives exactly `1`, and `Some(offset)` gives `offset | 1 | 1 << 63`; both are what `qemu-io` stores for a zero
/// cluster (`write -z`, without and with a host cluster already allocated) and both read back as a zero cluster.
///
/// # Errors
/// [`Error::Malformed`] for `cluster_bits` outside 9..=21 or an offset that is zero, not cluster aligned or 2^56 or more.
pub fn l2_zero_entry(host_offset: Option<u64>, cluster_bits: u32) -> Result<u64, Error> {
    if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Err(Error::Malformed("cluster_bits outside 9 to 21"));
    }
    let Some(offset) = host_offset else {
        // Lines 592-595: offset 0 with bit 63 clear is "unallocated"; with bit 0 set it is a zero cluster that owns no
        // host cluster (lines 619-622: the backing file is not consulted for it).
        return Ok(ZERO_FLAG);
    };
    if offset == 0 {
        // Lines 592-595: an offset of 0 means unallocated (or the external data file case, refused here).
        return Err(Error::Malformed("offset is zero (means unallocated)"));
    }
    if offset & ((1u64 << cluster_bits) - 1) != 0 {
        return Err(Error::Malformed("offset not cluster aligned"));
    }
    if offset >= OFFSET_LIMIT {
        return Err(Error::Malformed("offset does not fit bits 9-55"));
    }
    // Bits 1-8 and 56-62 stay clear (lines 589, 597, 565); bit 63 says the preallocated cluster has refcount one.
    Ok(offset | ZERO_FLAG | COPIED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClusterKind, Header, Image};
    use alloc::vec;
    use alloc::vec::Vec;

    /// L2 entries read from images made by `qemu-img` 11.1.4 / `qemu-io` in WSL `archlinux` on 2026-12-23 with a hex
    /// dump of the L2 table: `write -z 0 64k` on a fresh image (cluster unallocated), the same over an overlay with a
    /// backing file (both clusters, one of which the backing file holds data for), and `write -z -u` after data: all
    /// stored `0x0000000000000001`.
    const QEMU_ZERO_NO_HOST: u64 = 0x0000_0000_0000_0001;
    /// `tests/oracle/make.sh`'s `zero.qcow2` (`cluster_bits` 16): data written at clusters 0 and 2, then `write -z` over
    /// them: L2[0] = `0x8000000000050001`, L2[2] = `0x8000000000060001` (the recorded `zero.map.json` offsets 327680
    /// and 393216).
    const QEMU_ZERO_HOST: [(u64, u64); 2] = [
        (0x5_0000, 0x8000_0000_0005_0001),
        (0x6_0000, 0x8000_0000_0006_0001),
    ];

    #[test]
    fn none_form_equals_what_qemu_stores() {
        for bits in 9..=21 {
            assert_eq!(
                l2_zero_entry(None, bits),
                Ok(QEMU_ZERO_NO_HOST),
                "bits {bits}"
            );
        }
    }

    #[test]
    fn some_form_equals_what_qemu_stores() {
        for (off, want) in QEMU_ZERO_HOST {
            assert_eq!(l2_zero_entry(Some(off), 16), Ok(want));
        }
    }

    #[test]
    fn some_form_sets_exactly_the_offset_bit_zero_and_bit_63() {
        for bits in [9u32, 12, 16, 21] {
            let cs = 1u64 << bits;
            for off in [cs, 2 * cs, 37 * cs, (1u64 << 56) - cs] {
                let e = l2_zero_entry(Some(off), bits).unwrap();
                assert_eq!(e & !(1 | 1 << 63), off, "offset bits survive, nothing else");
                assert_eq!(e & 1, 1);
                assert_eq!(e >> 63, 1);
            }
        }
    }

    #[test]
    fn rejections() {
        for form in [None, Some(4096u64)] {
            assert!(l2_zero_entry(form, 12).is_ok());
            for bad in [0u32, 8, 22, 31, 32, u32::MAX] {
                assert!(
                    matches!(l2_zero_entry(form, bad), Err(Error::Malformed(_))),
                    "bits {bad}"
                );
            }
            assert!(l2_zero_entry(form, 9).is_ok());
            assert!(l2_zero_entry(form.map(|_| 1 << 21), 21).is_ok());
        }
        assert!(
            matches!(l2_zero_entry(Some(0), 12), Err(Error::Malformed(_))),
            "zero"
        );
        assert!(
            matches!(l2_zero_entry(Some(1), 12), Err(Error::Malformed(_))),
            "1"
        );
        assert!(
            matches!(
                l2_zero_entry(Some(4096 + 512), 12),
                Err(Error::Malformed(_))
            ),
            "unaligned"
        );
        assert!(
            matches!(l2_zero_entry(Some(4095), 12), Err(Error::Malformed(_))),
            "4095"
        );
        assert!(
            matches!(l2_zero_entry(Some(1 << 56), 12), Err(Error::Malformed(_))),
            "2^56"
        );
        assert!(
            matches!(l2_zero_entry(Some(1 << 63), 12), Err(Error::Malformed(_))),
            "2^63"
        );
        assert!(
            matches!(l2_zero_entry(Some(!4095u64), 12), Err(Error::Malformed(_))),
            "max"
        );
        assert!(l2_zero_entry(Some((1 << 56) - 4096), 12).is_ok());
        // An offset aligned at 512 is not aligned at 4096 and the other way round: alignment follows cluster_bits.
        assert!(l2_zero_entry(Some(512), 9).is_ok());
        assert!(matches!(
            l2_zero_entry(Some(512), 10),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            l2_zero_entry(Some(1 << 21), 22),
            Err(Error::Malformed(_))
        ));
    }

    fn header(version: u32, cluster_bits: u32, size: u64) -> Header {
        let cs = 1u64 << cluster_bits;
        Header {
            version,
            backing_file_offset: 0,
            backing_file_size: 0,
            cluster_bits,
            size,
            crypt_method: 0,
            l1_size: 1,
            l1_table_offset: cs,
            refcount_table_offset: 0,
            refcount_table_clusters: 0,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: if version == 3 { 104 } else { 72 },
            compression_type: 0,
        }
    }

    /// Cluster 0 unused, 1 the L1 table (one entry), 2 the L2 table, 3 holding 0xaa bytes. `entry` is L2[0].
    fn image(version: u32, bits: u32, entry: u64) -> Vec<u8> {
        let cs = 1usize << bits;
        let mut img = vec![0u8; 4 * cs];
        img[cs..cs + 8].copy_from_slice(&((2 * cs as u64) | (1 << 63)).to_be_bytes());
        img[2 * cs..2 * cs + 8].copy_from_slice(&entry.to_be_bytes());
        img[3 * cs..].fill(0xaa);
        let _ = version;
        img
    }

    fn open(version: u32, bits: u32, entry: u64) -> (Vec<u8>, Header) {
        (
            image(version, bits, entry),
            header(version, bits, 4 << bits),
        )
    }

    #[test]
    fn a_zero_entry_reads_as_a_zero_cluster_through_image() {
        for bits in [9u32, 12, 16] {
            let cs = 1u64 << bits;
            // None form, then the Some form pointing at the 0xaa cluster (its bytes must not be read), then the Some
            // form pointing beyond the end of the file.
            for (entry, what) in [
                (l2_zero_entry(None, bits).unwrap(), "None"),
                (
                    l2_zero_entry(Some(3 * cs), bits).unwrap(),
                    "Some, data cluster",
                ),
                (
                    l2_zero_entry(Some(2 * cs), bits).unwrap(),
                    "Some, the L2 table",
                ),
            ] {
                let (img, h) = open(3, bits, entry);
                let image = Image::from_parts(&img[..], h);
                assert_eq!(
                    image.map_cluster(0),
                    Ok(ClusterKind::Zero),
                    "{what} bits {bits}"
                );
                let mut buf = vec![0x55u8; usize::try_from(cs).unwrap()];
                image.read_at(0, &mut buf).unwrap();
                assert!(buf.iter().all(|&b| b == 0), "{what} reads zeros");
                // The next cluster has no entry: unallocated, which is not the same thing as zero.
                assert_eq!(image.map_cluster(cs), Ok(ClusterKind::Unallocated));
            }
        }
    }

    #[test]
    fn version_2_refuses_the_zero_flag() {
        for entry in [
            l2_zero_entry(None, 12).unwrap(),
            l2_zero_entry(Some(3 << 12), 12).unwrap(),
        ] {
            let (img, h) = open(2, 12, entry);
            let image = Image::from_parts(&img[..], h);
            assert!(matches!(image.map_cluster(0), Err(Error::Malformed(_))));
            let mut b = [0u8; 4];
            assert!(image.read_at(0, &mut b).is_err());
        }
    }

    /// Flip each of the 64 bits of both forms and read the result through `Image`; the expected classification is
    /// derived from the specification's bit meanings, independently of `l2_zero_entry`.
    #[test]
    fn bit_flip_sweep() {
        for bits in [9u32, 12, 16] {
            let cs = 1u64 << bits;
            for base in [
                l2_zero_entry(None, bits).unwrap(),
                l2_zero_entry(Some(3 * cs), bits).unwrap(),
            ] {
                for bit in 0..64u32 {
                    let e = base ^ (1u64 << bit);
                    let (img, h) = open(3, bits, e);
                    let image = Image::from_parts(&img[..], h);
                    let got = image.map_cluster(0);
                    // Expected, from lines 561-597.
                    let host = e & (((1u64 << 56) - 1) & !511);
                    // Bit 62 selects the compressed descriptor, a different layout (`tests/qcow2_read/compressed.rs`).
                    if e >> 62 & 1 == 1 {
                        continue;
                    }
                    let want = if e & 0x1fe != 0 || e >> 56 & 0x3f != 0 {
                        Err(Error::Malformed("reserved bits set in an L2 entry"))
                    } else if host & (cs - 1) != 0 {
                        Err(Error::Malformed("host cluster offset not cluster aligned"))
                    } else if e & 1 == 1 {
                        Ok(ClusterKind::Zero)
                    } else if host == 0 && e >> 63 == 0 {
                        Ok(ClusterKind::Unallocated)
                    } else if host == 0 {
                        Err(Error::Malformed(
                            "host offset 0 with the copied bit (external data file)",
                        ))
                    } else {
                        Ok(ClusterKind::Standard { host_offset: host })
                    };
                    // A flipped offset bit may point outside the 4-cluster file: that is a different, legitimate error.
                    if let (
                        Ok(ClusterKind::Standard { .. }),
                        Err(Error::Malformed("host cluster outside the source")),
                    ) = (&want, &got)
                    {
                        continue;
                    }
                    assert_eq!(got, want, "bits {bits} base {base:#x} flip {bit}");
                }
            }
        }
    }
}

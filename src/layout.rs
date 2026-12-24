//! File layout planning for `qcow2.write` (`qemuspecs:qcow2@v11.1.4§10` and `§11`; line numbers below are those of `qcow2.rst` at v11.1.4, see `docs/sources.md`).
//!
//! The planner is a pure function of a few counts. The file is, in order and each part cluster aligned: the header
//! cluster, the refcount table, the refcount blocks, the L1 table, the allocated L2 tables, then the data clusters. The
//! refcount blocks must themselves be counted by the refcounts they hold, so the plan solves that fixed point.

use crate::Error;
use crate::refcount::{MAX_REFCOUNT_ORDER, entries_per_block};

/// Smallest `cluster_bits`: spec line 41 ("Must not be less than 9").
const MIN_CLUSTER_BITS: u32 = 9;
/// Largest `cluster_bits` the crate accepts: spec lines 43-45 (QEMU's 2 MB limit), the same cap as `Header::parse`.
const MAX_CLUSTER_BITS: u32 = 21;
/// Cap on the L1 table and on the refcount table, the crate's cap in `header.rs` (32 MiB).
const MAX_TABLE_BYTES: u64 = 32 << 20;
/// Cap on the refcount table: QEMU's 8 MB limit, spec lines 474-479.
const MAX_REFCOUNT_TABLE_BYTES: u64 = 8 << 20;
/// Bytes in a table entry: L1 entries, L2 entries and refcount table entries are each 64 bits (the `sizeof(uint64_t)` of the L2 formula,
/// spec line 534; the entry layouts at lines 493-502 and 544-557).
const ENTRY_SIZE: u64 = 8;
/// Host offsets of metadata and clusters must stay below 2^56 (spec lines 469-471 and 524-525: 64 PB, 56 bits; L1 and
/// L2 entries hold bits 9-55 of the offset, lines 550 and 591).
const MAX_HOST_BYTES: u64 = 1 << 56;

/// What the planner needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Number of bits addressing an offset within a cluster (the cluster size is `1 << cluster_bits`).
    pub cluster_bits: u32,
    /// Virtual disk size in bytes.
    pub virtual_size: u64,
    /// Number of L2 tables that hold at least one allocated cluster.
    pub l2_tables: u64,
    /// Number of allocated (non-zero) data clusters.
    pub data_clusters: u64,
}

/// Where everything goes. All offsets are bytes in the image file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The cluster size in bytes.
    pub cluster_size: u64,
    /// Entries in the L1 table (covers `virtual_size`).
    pub l1_entries: u64,
    /// Offset of the refcount table.
    pub refcount_table_offset: u64,
    /// Clusters the refcount table occupies.
    pub refcount_table_clusters: u64,
    /// Offset of the first refcount block; blocks are contiguous.
    pub refcount_blocks_offset: u64,
    /// Number of refcount blocks.
    pub refcount_blocks: u64,
    /// Offset of the L1 table.
    pub l1_offset: u64,
    /// Clusters the L1 table occupies.
    pub l1_clusters: u64,
    /// Offset of the first allocated L2 table; tables are contiguous.
    pub l2_offset: u64,
    /// Offset of the first data cluster; data clusters are contiguous.
    pub data_offset: u64,
    /// Total clusters in the file, every one with a refcount of 1.
    pub total_clusters: u64,
}

impl Layout {
    /// The file length in bytes (`total_clusters * cluster_size`).
    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.total_clusters * self.cluster_size
    }

    /// Plan the file for `params`, with 16-bit refcounts (`refcount_order` 4).
    ///
    /// # Errors
    /// [`Error::Malformed`] for a `cluster_bits` outside 9 to 21 (the range `Header::parse` accepts), for more L2
    /// tables than L1 entries, and for more data clusters than the L2 tables can hold;
    /// [`Error::TooLarge`] when a table would exceed the 32 MiB cap or an offset would overflow 64 bits (or reach
    /// 2^56, the largest host offset the L1 and L2 entries can hold).
    pub fn plan(params: &Params) -> Result<Self, Error> {
        Self::plan_with_order(params, 4)
    }

    /// Like [`Layout::plan`] with refcount entries of `1 << refcount_order` bits (0 to 6).
    ///
    /// # Errors
    /// As [`Layout::plan`], and [`Error::Malformed`] for a `refcount_order` above 6.
    pub fn plan_with_order(params: &Params, refcount_order: u32) -> Result<Self, Error> {
        if refcount_order > MAX_REFCOUNT_ORDER {
            return Err(Error::Malformed("refcount_order"));
        }
        let bits = params.cluster_bits;
        if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&bits) {
            return Err(Error::Malformed("cluster_bits"));
        }
        let cluster_size = 1u64 << bits;

        // Spec lines 534-537: l2_entries = cluster_size / sizeof(uint64_t); l1_index = (offset / cluster_size) /
        // l2_entries. The L1 table needs one entry for each L2 table that covers a guest cluster, so
        // l1_entries = ceil(guest clusters / l2_entries). `div_ceil` cannot overflow.
        let l2_entries = cluster_size / ENTRY_SIZE;
        let guest_clusters = params.virtual_size.div_ceil(cluster_size);
        let l1_entries = guest_clusters.div_ceil(l2_entries);
        if params.l2_tables > l1_entries {
            return Err(Error::Malformed("more L2 tables than L1 entries"));
        }
        // An L2 table is one cluster of `l2_entries` entries (spec lines 518-519, 534). If the product overflows
        // u64 it exceeds every `data_clusters`.
        if let Some(capacity) = params.l2_tables.checked_mul(l2_entries) {
            if params.data_clusters > capacity {
                return Err(Error::Malformed(
                    "more data clusters than the L2 tables hold",
                ));
            }
        }
        // The L1 table is l1_entries 8-byte entries in whole clusters (spec lines 517-518, header `l1_size` at lines
        // 69-70). The cap is the one `Header::parse` applies to l1_size; it also makes the multiplication safe.
        if l1_entries > MAX_TABLE_BYTES / ENTRY_SIZE {
            return Err(Error::TooLarge("L1 table above 32 MiB"));
        }
        let l1_clusters = (l1_entries * ENTRY_SIZE).div_ceil(cluster_size);

        // Everything except the refcount table and the refcount blocks: the header cluster, the L1 table, the L2
        // tables and the data.
        let base = 1u64
            .checked_add(l1_clusters)
            .and_then(|n| n.checked_add(params.l2_tables))
            .and_then(|n| n.checked_add(params.data_clusters))
            .ok_or(Error::TooLarge("cluster count overflows 64 bits"))?;

        // Spec line 484: refcount_block_entries = cluster_size * 8 / refcount_bits, and the refcount table
        // holds one 8-byte pointer per block (lines 463-467 and 496-499), so t(b) = ceil(8 b / cluster_size) table clusters.
        // The width is `1 << refcount_order` bits (lines 177-182); `entries_per_block` rejects an order above 6.
        let per_block = entries_per_block(cluster_size, refcount_order)?;
        // Find the least b with b * per_block >= base + t(b) + b (every cluster, the refcount structures included,
        // has a refcount entry). Let g(b) = ceil((base + t(b) + b) / per_block); the answer is the least fixed
        // point g(b) = b.
        //
        // Termination. g is monotone nondecreasing, and b starts at 0 <= g(0). While b != g(b) the iteration
        // sets b to g(b) > b (by induction b <= the least fixed point, as g is monotone, so g(b) never jumps
        // past it), so b strictly increases and ends on the least fixed point, which is therefore also the
        // minimal block count. A fixed point exists: per_block >= 64 (cluster_size >= 512 bytes of 8 bits each, at most 64 bits per
        // entry), t(b) <= b / 64 + 1, so for b >= base / (per_block - 2) + 2 we get b * per_block - b - t(b) - base >= 0, i.e. g(b) <= b.
        // The loop is also bounded unconditionally: t(b) * cluster_size is checked against the 32 MiB cap on
        // every pass, so b <= 32 MiB / 8 = 4 Mi and the loop runs at most 4 Mi + 1 times. In fact it runs only
        // a handful of times: the first step is ceil(base / per_block) and each later step adds about 1/per_block
        // of the previous one.
        let mut blocks = 0u64;
        let (blocks, table_clusters) = loop {
            let table_bytes = blocks * ENTRY_SIZE; // blocks <= 4 Mi here, no overflow
            let table_clusters = table_bytes.div_ceil(cluster_size);
            let total = base
                .checked_add(table_clusters)
                .and_then(|n| n.checked_add(blocks))
                .ok_or(Error::TooLarge("cluster count overflows 64 bits"))?;
            let needed = total.div_ceil(per_block);
            if needed == blocks {
                break (blocks, table_clusters);
            }
            // needed > blocks. Spec gives no maximum for refcount_table_clusters; lines 474-479 give QEMU's 8 MB limit, adopted.
            if needed > MAX_REFCOUNT_TABLE_BYTES / ENTRY_SIZE {
                return Err(Error::TooLarge("refcount table above 8 MB"));
            }
            blocks = needed;
        };

        let total_clusters = base
            .checked_add(table_clusters)
            .and_then(|n| n.checked_add(blocks))
            .ok_or(Error::TooLarge("cluster count overflows 64 bits"))?;
        let file_len = total_clusters
            .checked_mul(cluster_size)
            .filter(|&len| len <= MAX_HOST_BYTES)
            .ok_or(Error::TooLarge("file length reaches 2^56 bytes"))?;
        debug_assert!(file_len >= cluster_size);

        // Every offset below is at most file_len <= 2^56, so none of these products can overflow.
        let refcount_table_offset = cluster_size;
        let refcount_blocks_offset = refcount_table_offset + table_clusters * cluster_size;
        let l1_offset = refcount_blocks_offset + blocks * cluster_size;
        let l2_offset = l1_offset + l1_clusters * cluster_size;
        let data_offset = l2_offset + params.l2_tables * cluster_size;
        Ok(Self {
            cluster_size,
            l1_entries,
            refcount_table_offset,
            refcount_table_clusters: table_clusters,
            refcount_blocks_offset,
            refcount_blocks: blocks,
            l1_offset,
            l1_clusters,
            l2_offset,
            data_offset,
            total_clusters,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Header;
    use alloc::vec::Vec;

    fn p(cluster_bits: u32, virtual_size: u64, l2_tables: u64, data_clusters: u64) -> Params {
        Params {
            cluster_bits,
            virtual_size,
            l2_tables,
            data_clusters,
        }
    }

    fn plan(
        cluster_bits: u32,
        virtual_size: u64,
        l2_tables: u64,
        data_clusters: u64,
    ) -> Result<Layout, Error> {
        Layout::plan(&p(cluster_bits, virtual_size, l2_tables, data_clusters))
    }

    /// Refcount table clusters for `blocks` blocks, written independently of `plan`.
    fn table_clusters_for(blocks: u64, cluster_size: u64) -> u64 {
        (blocks * 8).div_ceil(cluster_size)
    }

    /// Every invariant a plan has to satisfy for `params`.
    fn check(params: &Params, l: &Layout) {
        check_order(params, l, 4);
    }

    /// As `check` for entries of `1 << order` bits. The per-block count is written out again here from spec line 481
    /// (`cluster_size * 8 / refcount_bits`), independently of `entries_per_block`.
    fn check_order(params: &Params, l: &Layout, order: u32) {
        let cs = 1u64 << params.cluster_bits;
        assert_eq!(l.cluster_size, cs);
        let l2_entries = cs / 8;
        let entries_per_block = cs * 8 / (1u64 << order);
        assert_eq!(
            l.l1_entries,
            params.virtual_size.div_ceil(cs).div_ceil(l2_entries)
        );
        assert_eq!(l.l1_clusters, (l.l1_entries * 8).div_ceil(cs));
        // regions in order, aligned, contiguous
        let regions = [
            (0, 1),
            (l.refcount_table_offset, l.refcount_table_clusters),
            (l.refcount_blocks_offset, l.refcount_blocks),
            (l.l1_offset, l.l1_clusters),
            (l.l2_offset, params.l2_tables),
            (l.data_offset, params.data_clusters),
        ];
        let mut next = 0u64;
        for (offset, clusters) in regions {
            assert_eq!(offset % cs, 0, "aligned");
            assert_eq!(offset, next, "contiguous, ordered, not overlapping");
            next = offset + clusters * cs;
        }
        assert_eq!(l.total_clusters * cs, next);
        assert_eq!(l.file_len(), next);
        assert_eq!(
            l.total_clusters,
            1 + l.refcount_table_clusters
                + l.refcount_blocks
                + l.l1_clusters
                + params.l2_tables
                + params.data_clusters
        );
        // every cluster has a refcount entry, and the table has room for the blocks
        assert!(l.refcount_blocks * entries_per_block >= l.total_clusters);
        assert!(l.refcount_table_clusters * cs >= l.refcount_blocks * 8);
        assert_eq!(
            l.refcount_table_clusters,
            table_clusters_for(l.refcount_blocks, cs)
        );
        // minimal: one block fewer would not cover the clusters it would leave
        let fewer = l.refcount_blocks - 1;
        assert!(
            fewer * entries_per_block < l.total_clusters,
            "weak minimality"
        );
        let total_with_fewer =
            l.total_clusters - l.refcount_table_clusters + table_clusters_for(fewer, cs) - 1;
        assert!(
            fewer * entries_per_block < total_with_fewer,
            "strict minimality"
        );
    }

    #[test]
    fn empty_image_is_header_table_and_one_block() {
        let l = plan(16, 0, 0, 0).unwrap();
        assert_eq!(l.l1_entries, 0);
        assert_eq!(l.l1_clusters, 0);
        assert_eq!(l.refcount_table_clusters, 1);
        assert_eq!(l.refcount_blocks, 1);
        assert_eq!(l.total_clusters, 3);
        assert_eq!(l.refcount_table_offset, 65536);
        assert_eq!(l.refcount_blocks_offset, 2 * 65536);
        assert_eq!(l.l1_offset, 3 * 65536);
        assert_eq!(l.data_offset, 3 * 65536);
        check(&p(16, 0, 0, 0), &l);
    }

    #[test]
    fn one_data_cluster() {
        let params = p(16, 1 << 20, 1, 1);
        let l = plan(16, 1 << 20, 1, 1).unwrap();
        assert_eq!(l.l1_entries, 1);
        assert_eq!(l.l1_clusters, 1);
        assert_eq!(l.total_clusters, 1 + 1 + 1 + 1 + 1 + 1);
        assert_eq!(l.l2_offset, 4 * 65536);
        assert_eq!(l.data_offset, 5 * 65536);
        check(&params, &l);
    }

    #[test]
    fn full_l2_table_and_one_more() {
        // 64 KiB clusters: 8192 entries per L2 table (spec line 534).
        let cs = 65536u64;
        let full = 8192u64;
        let l = plan(16, full * cs, 1, full).unwrap();
        assert_eq!(l.l1_entries, 1);
        check(&p(16, full * cs, 1, full), &l);
        // One more guest cluster needs a second L1 entry; one more data cluster needs a second L2 table.
        let l = plan(16, (full + 1) * cs, 2, full + 1).unwrap();
        assert_eq!(l.l1_entries, 2);
        check(&p(16, (full + 1) * cs, 2, full + 1), &l);
        assert_eq!(
            plan(16, (full + 1) * cs, 1, full + 1),
            Err(Error::Malformed(
                "more data clusters than the L2 tables hold"
            ))
        );
        assert_eq!(
            plan(16, full * cs, 2, full),
            Err(Error::Malformed("more L2 tables than L1 entries"))
        );
        // a partial last guest cluster still counts
        assert_eq!(plan(16, full * cs + 1, 2, 1).unwrap().l1_entries, 2);
    }

    #[test]
    fn small_clusters_need_a_multi_cluster_refcount_table() {
        // 512-byte clusters: 256 refcounts per block, 64 table entries per table cluster.
        // 16384 clusters fill 64 blocks, so a bit more needs a second table cluster.
        let data = 20_000u64;
        let l2 = data.div_ceil(64);
        let params = p(9, l2 * 64 * 512, l2, data);
        let l = Layout::plan(&params).unwrap();
        assert!(l.refcount_table_clusters >= 2, "{l:?}");
        check(&params, &l);
        // the boundary: all of 40 table clusters worth of blocks
        let data = 600_000u64;
        let l2 = data.div_ceil(64);
        let params = p(9, l2 * 64 * 512, l2, data);
        let l = Layout::plan(&params).unwrap();
        assert!(l.refcount_table_clusters >= 5, "{l:?}");
        check(&params, &l);
    }

    #[test]
    fn two_mib_clusters() {
        let l = plan(21, 1 << 30, 1, 3).unwrap();
        assert_eq!(l.cluster_size, 2 << 20);
        assert_eq!(l.l1_entries, 1); // 512 guest clusters, 262144 entries per L2 table: one table covers it
        check(&p(21, 1 << 30, 1, 3), &l);
    }

    #[test]
    fn bad_cluster_bits() {
        for bits in [0, 8, 22, 31, 32, 63, 64, u32::MAX] {
            assert_eq!(
                plan(bits, 0, 0, 0),
                Err(Error::Malformed("cluster_bits")),
                "{bits}"
            );
        }
        assert!(plan(9, 0, 0, 0).is_ok());
        assert!(plan(21, 0, 0, 0).is_ok());
    }

    #[test]
    fn l1_cap_is_exact() {
        // 512-byte clusters: 64 entries per L2 table, so guest size = l1_entries * 64 * 512.
        let max = (32u64 << 20) / 8;
        let ok = plan(9, max * 64 * 512, 0, 0).unwrap();
        assert_eq!(ok.l1_entries, max);
        assert_eq!(ok.l1_clusters, max * 8 / 512);
        check(&p(9, max * 64 * 512, 0, 0), &ok);
        assert_eq!(
            plan(9, (max * 64 + 1) * 512, 0, 0),
            Err(Error::TooLarge("L1 table above 32 MiB"))
        );
        assert_eq!(
            plan(9, u64::MAX, 0, 0),
            Err(Error::TooLarge("L1 table above 32 MiB"))
        );
    }

    #[test]
    fn file_length_boundary_at_2_pow_56() {
        // With 2 MiB clusters, 2^56 bytes is 2^35 clusters. The L1 cap (4 Mi entries) lets the guest ask for more
        // data than that, so the 2^56 limit is the binding one. Bisect for the largest data count that succeeds.
        let cs = 1u64 << 21;
        let l2_entries = cs / 8;
        let try_data = |data: u64| {
            let l2 = data.div_ceil(l2_entries);
            plan(21, l2 * l2_entries * cs, l2, data)
        };
        let (mut lo, mut hi) = (0u64, 1u64 << 35);
        assert!(try_data(lo).is_ok());
        assert_eq!(
            try_data(hi),
            Err(Error::TooLarge("file length reaches 2^56 bytes"))
        );
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if try_data(mid).is_ok() {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let ok = try_data(lo).unwrap();
        assert!(ok.file_len() <= 1 << 56);
        let params = p(
            21,
            lo.div_ceil(l2_entries) * l2_entries * cs,
            lo.div_ceil(l2_entries),
            lo,
        );
        check(&params, &ok);
        assert_eq!(
            try_data(hi),
            Err(Error::TooLarge("file length reaches 2^56 bytes"))
        );
        // A file of exactly 2^56 bytes is allowed: some data count in the last stretch lands on it.
        let exact = (lo.saturating_sub(4)..=lo)
            .filter_map(|d| try_data(d).ok())
            .find(|l| l.file_len() == 1 << 56);
        assert!(
            exact.is_some(),
            "no plan of exactly 2^56 bytes near the limit"
        );
    }

    #[test]
    fn the_refcount_table_cap_is_8_mib_and_the_boundary_is_exact() {
        // At the largest image the L1 cap allows, small clusters need more refcount table than QEMU's 8 MB limit
        // (spec lines 474-479): the plan fails with that error, never with a bigger table.
        for bits in 9..=21u32 {
            let cs = 1u64 << bits;
            let l1 = (32u64 << 20) / 8;
            let l2_entries = cs / 8;
            match plan(bits, l1 * l2_entries * cs, l1, l1 * l2_entries) {
                Err(Error::TooLarge(what)) => {
                    assert!(
                        what == "refcount table above 8 MB"
                            || what == "file length reaches 2^56 bytes",
                        "{bits}: {what}"
                    );
                }
                Err(e) => panic!("{bits}: {e:?}"),
                Ok(layout) => assert!(layout.refcount_table_clusters * cs <= 8 << 20, "{bits}"),
            }
        }
        // Bisect the exact boundary at 512 byte clusters: the largest data count that plans has a table within 8 MiB,
        // and one more cluster of data needs more than 8 MiB.
        let bits = 9;
        let l1 = (32u64 << 20) / 8;
        let virt = l1 * 64 * 512;
        let (mut lo, mut hi) = (0u64, l1 * 64);
        assert!(plan(bits, virt, l1, lo).is_ok());
        assert!(plan(bits, virt, l1, hi).is_err());
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if plan(bits, virt, l1, mid).is_ok() {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let ok = plan(bits, virt, l1, lo).unwrap();
        assert!(ok.refcount_table_clusters * 512 <= 8 << 20);
        assert!(
            ok.refcount_table_clusters * 512 > (8 << 20) - 512 * 2,
            "the largest plan nearly fills the cap"
        );
        assert_eq!(
            plan(bits, virt, l1, hi),
            Err(Error::TooLarge("refcount table above 8 MB"))
        );
    }

    #[test]
    fn overflow_is_an_error_not_a_panic() {
        // data_clusters and l2_tables at u64::MAX with huge virtual size: caps trip, nothing overflows.
        let r = plan(21, u64::MAX, u64::MAX, u64::MAX);
        assert!(
            matches!(r, Err(Error::Malformed(_) | Error::TooLarge(_))),
            "{r:?}"
        );
        let r = plan(9, u64::MAX, 1, u64::MAX);
        assert!(r.is_err());
        // l2_tables * l2_entries overflows u64 but the L1 cap still decides first-or-after without panic
        for bits in 9..=21 {
            let _ = plan(bits, u64::MAX, u64::MAX, u64::MAX);
            let _ = plan(bits, u64::MAX, 0, u64::MAX);
            let _ = plan(bits, 0, 0, u64::MAX);
        }
        // sum overflow: base would exceed u64
        assert_eq!(
            plan(21, 0, 0, u64::MAX),
            Err(Error::Malformed(
                "more data clusters than the L2 tables hold"
            ))
        );
        // The base sum overflows only through l1_clusters + l2_tables + data_clusters: data limited by l2_tables
        // which is limited by l1_entries (< 2^22), so the checked_add paths are unreachable by construction; the
        // file-length multiplication is the real overflow guard.
        let r = plan(21, 1 << 62, 1 << 20, 1 << 36);
        assert!(r.is_err());
    }

    #[test]
    fn exhaustive_small_parameters() {
        let mut plans = 0u32;
        for bits in 9..=12u32 {
            let cs = 1u64 << bits;
            let l2_entries = cs / 8;
            let limit: u64 = if bits == 9 { 40_000 } else { 6_000 };
            for data in 0..=limit {
                for extra_l2 in [0u64, 1] {
                    let l2 = data.div_ceil(l2_entries) + extra_l2;
                    for vsize in [l2 * l2_entries * cs, (l2 * l2_entries + 1) * cs] {
                        let params = p(bits, vsize, l2, data);
                        match Layout::plan(&params) {
                            Ok(l) => {
                                check(&params, &l);
                                plans += 1;
                            }
                            Err(e) => panic!("{params:?} failed with {e:?}"),
                        }
                    }
                }
            }
        }
        assert!(plans > 100_000);
    }

    #[test]
    fn order_four_is_plan() {
        for (bits, vs, l2, data) in [(9, 1 << 20, 3, 100), (16, 1 << 30, 1, 5000), (12, 0, 0, 0)] {
            let params = p(bits, vs, l2, data);
            assert_eq!(Layout::plan_with_order(&params, 4), Layout::plan(&params));
        }
    }

    #[test]
    fn bad_refcount_orders_are_malformed() {
        let params = p(16, 0, 0, 0);
        for order in [7u32, 8, 63, u32::MAX] {
            assert_eq!(
                Layout::plan_with_order(&params, order),
                Err(Error::Malformed("refcount_order")),
                "{order}"
            );
        }
        // the order is checked before anything else
        assert_eq!(
            Layout::plan_with_order(&p(0, 0, 0, 0), 7),
            Err(Error::Malformed("refcount_order"))
        );
        for order in 0..=6 {
            assert!(Layout::plan_with_order(&params, order).is_ok());
        }
    }

    #[test]
    fn narrow_entries_need_fewer_blocks_and_wide_entries_more() {
        // 512 byte clusters, 1000 data clusters: 64-bit entries hold 64 per block, 1-bit entries 4096.
        let params = p(9, 1000 * 512, 16, 1000);
        let blocks: Vec<u64> = (0..=6)
            .map(|o| Layout::plan_with_order(&params, o).unwrap().refcount_blocks)
            .collect();
        assert_eq!(blocks[0], 1);
        assert!(blocks.windows(2).all(|w| w[0] <= w[1]), "{blocks:?}");
        assert!(blocks[6] > 16, "{blocks:?}");
        for (o, &b) in (0u32..).zip(blocks.iter()) {
            let l = Layout::plan_with_order(&params, o).unwrap();
            check_order(&params, &l, o);
            assert_eq!(l.refcount_blocks, b);
        }
    }

    #[test]
    fn exhaustive_small_parameters_every_order() {
        let mut plans = 0u32;
        for order in 0..=6u32 {
            for bits in 9..=11u32 {
                let cs = 1u64 << bits;
                let l2_entries = cs / 8;
                let limit: u64 = if bits == 9 { 12_000 } else { 3_000 };
                for data in (0..=limit).step_by(if order == 6 && bits == 9 { 1 } else { 3 }) {
                    for extra_l2 in [0u64, 1] {
                        let l2 = data.div_ceil(l2_entries) + extra_l2;
                        for vsize in [l2 * l2_entries * cs, (l2 * l2_entries + 1) * cs] {
                            let params = p(bits, vsize, l2, data);
                            let l = Layout::plan_with_order(&params, order)
                                .unwrap_or_else(|e| panic!("{order} {params:?}: {e:?}"));
                            check_order(&params, &l, order);
                            plans += 1;
                        }
                    }
                }
            }
        }
        assert!(plans > 50_000);
    }

    #[test]
    fn block_count_steps_exactly_at_the_boundary_for_every_order() {
        // Bisect, per order, the first data count that needs a second refcount block (no L1/L2 beyond what the
        // data needs): the count with one block fits `per_block` clusters exactly, written out from spec line 481.
        for order in 0..=6u32 {
            let cs = 512u64;
            let per = (cs * 8) >> order;
            let at = |data: u64| {
                let l2 = data.div_ceil(64);
                Layout::plan_with_order(&p(9, l2 * 64 * cs, l2, data), order).unwrap()
            };
            let mut data = 0;
            while at(data).refcount_blocks == 1 {
                data += 1;
            }
            // The last one-block plan filled its block exactly; one more cluster of data overflowed it.
            let last = at(data - 1);
            assert_eq!(last.refcount_blocks, 1, "{order}");
            assert!(last.total_clusters <= per, "{order}");
            assert!(at(data).total_clusters > per, "{order}");
        }
    }

    #[test]
    fn caps_still_apply_for_every_order() {
        // 512 byte clusters at the L1 cap: 64-bit refcounts need far more table than 8 MB allows.
        let l1 = (32u64 << 20) / 8;
        let params = p(9, l1 * 64 * 512, l1, l1 * 64);
        assert_eq!(
            Layout::plan_with_order(&params, 6),
            Err(Error::TooLarge("refcount table above 8 MB"))
        );
        // The 2^56 file cap: with 2 MiB clusters the data count that breaks it is the same for every order.
        let cs = 1u64 << 21;
        let l2_entries = cs / 8;
        let data = 1u64 << 35;
        let l2 = data.div_ceil(l2_entries);
        for order in 0..=6 {
            let r = Layout::plan_with_order(&p(21, l2 * l2_entries * cs, l2, data), order);
            assert!(matches!(r, Err(Error::TooLarge(_))), "{order}: {r:?}");
        }
    }

    #[test]
    fn matches_the_recorded_qemu_image() {
        // tests/oracle/recorded/v3-4k.qcow2: 28 KiB, 4 KiB clusters, virtual size 256 KiB. qemu orders the parts
        // differently, so compare counts: one L1 entry, one refcount table cluster, one refcount block, one L2
        // table, and every one of the 7 clusters accounted for.
        static IMAGE: &[u8] = include_bytes!("../tests/oracle/recorded/v3-4k.qcow2");
        let h = Header::parse(IMAGE).unwrap();
        let l = plan(h.cluster_bits, h.size, 1, 2).unwrap();
        assert_eq!(l.l1_entries, u64::from(h.l1_size));
        assert_eq!(
            l.refcount_table_clusters,
            u64::from(h.refcount_table_clusters)
        );
        assert_eq!(l.refcount_blocks, 1);
        assert_eq!(l.file_len(), IMAGE.len() as u64);
        check(&p(h.cluster_bits, h.size, 1, 2), &l);
    }
}

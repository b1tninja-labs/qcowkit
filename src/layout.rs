//! File layout planning for `qcow2.write` (spec lines 453-622 of `qcow2.rst`, see `docs/sources.md`).
//!
//! The planner is a pure function of a few counts. The file is, in order and each part cluster aligned: the header
//! cluster, the refcount table, the refcount blocks, the L1 table, the allocated L2 tables, then the data clusters. The
//! refcount blocks must themselves be counted by the refcounts they hold, so the plan solves that fixed point.

use crate::Error;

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
    /// [`Error::Malformed`] for a `cluster_bits` outside 9 to 21 (the range `Header::parse` accepts);
    /// [`Error::TooLarge`] when a table would exceed the 32 MiB cap or an offset would overflow 64 bits.
    pub fn plan(params: &Params) -> Result<Self, Error> {
        let _ = params;
        Err(Error::Unsupported("layout planning is not built"))
    }
}

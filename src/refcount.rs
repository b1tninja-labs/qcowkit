//! Refcount block entry widths other than 16 bits (`qcow2.write`; spec lines 177-182 and 453-509 of `qcow2.rst`):
//! `refcount_order` 0 to 6 means 1, 2, 4, 8, 16, 32 or 64 bit entries.

use crate::Error;

/// The largest `refcount_order` the spec allows (line 182).
pub const MAX_REFCOUNT_ORDER: u32 = 6;

/// Entries in one refcount block: `cluster_size * 8 / (1 << order)`.
///
/// # Errors
/// [`Error::Malformed`] when `order` is above [`MAX_REFCOUNT_ORDER`].
pub fn entries_per_block(cluster_size: u64, order: u32) -> Result<u64, Error> {
    let _ = (cluster_size, order);
    Err(Error::Unsupported("entries_per_block is not built"))
}

/// Fill one refcount block of `1 << order` bit entries (`block.len()` is the cluster size) for block number
/// `block_index`: every cluster below `total_clusters` gets a refcount of 1, the rest 0. Sub-byte widths pack entries
/// least significant bit first within a byte (spec lines 506-508); wider entries are big endian.
///
/// # Errors
/// [`Error::Malformed`] when `order` is above [`MAX_REFCOUNT_ORDER`].
pub fn fill_block(
    block: &mut [u8],
    block_index: u64,
    total_clusters: u64,
    order: u32,
) -> Result<(), Error> {
    let _ = (block, block_index, total_clusters, order);
    Err(Error::Unsupported("fill_block is not built"))
}

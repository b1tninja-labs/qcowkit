//! Byte encoders for `qcow2.write`: the inverse of `Header::parse` and of the table-entry decoding in `mapping`.

use crate::{Error, Header};

/// Encode a version 3 header (104 bytes, no additional fields, no extensions) from `h`. Fields that `h` leaves at the
/// refused features (feature masks, snapshots, encryption) must be zero; the encoder does not check them.
///
/// The result must parse back to `h` with `Header::parse` (given a source long enough for its clusters).
#[must_use]
pub fn header_v3(h: &Header) -> [u8; 104] {
    let _ = h;
    [0; 104]
}

/// An L1 table entry for an L2 table at `l2_offset`, with the copied flag (bit 63) set because every cluster written
/// has a refcount of exactly 1. Cluster-aligned, below 2^56.
///
/// # Errors
/// [`Error::Malformed`] when `l2_offset` is zero, not cluster aligned or does not fit the offset field.
pub fn l1_entry(l2_offset: u64, cluster_bits: u32) -> Result<u64, Error> {
    let _ = (l2_offset, cluster_bits);
    Err(Error::Unsupported("l1_entry is not built"))
}

/// An L2 table entry for a standard (uncompressed, non-zero-flag) cluster at `host_offset`, copied flag set.
///
/// # Errors
/// [`Error::Malformed`] when `host_offset` is zero, not cluster aligned or does not fit the offset field.
pub fn l2_entry(host_offset: u64, cluster_bits: u32) -> Result<u64, Error> {
    let _ = (host_offset, cluster_bits);
    Err(Error::Unsupported("l2_entry is not built"))
}

/// A refcount table entry for a refcount block at `block_offset`.
///
/// # Errors
/// [`Error::Malformed`] when `block_offset` is zero or not cluster aligned.
pub fn refcount_table_entry(block_offset: u64, cluster_bits: u32) -> Result<u64, Error> {
    let _ = (block_offset, cluster_bits);
    Err(Error::Unsupported("refcount_table_entry is not built"))
}

/// Fill one refcount block (`block.len()` is the cluster size, 16-bit big endian entries) for refcount block number
/// `block_index`: every cluster below `total_clusters` gets a refcount of 1, the rest 0.
pub fn fill_refcount_block(block: &mut [u8], block_index: u64, total_clusters: u64) {
    let _ = (block, block_index, total_clusters);
}

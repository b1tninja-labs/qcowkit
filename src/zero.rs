//! Explicit zero clusters (`qcow2.write`; spec lines 580-587 and 619-622 of `qcow2.rst`): the zero flag of the standard
//! cluster descriptor, needed when a backing file exists (an unallocated cluster would read the backing file) or when a
//! caller wants zero clusters recorded rather than omitted.

use crate::Error;

/// An L2 table entry for a cluster that reads as all zeros: bit 0 (the zero flag) set, the copied flag (bit 63) set
/// only when a host cluster is allocated. With `host_offset` `None` no host cluster is allocated (offset 0, bit 63
/// clear); with `Some(offset)` the cluster is a preallocation at that cluster-aligned offset below 2^56.
///
/// # Errors
/// [`Error::Malformed`] for `cluster_bits` outside 9..=21 or an offset that is zero, not cluster aligned or 2^56 or more.
pub fn l2_zero_entry(host_offset: Option<u64>, cluster_bits: u32) -> Result<u64, Error> {
    let _ = (host_offset, cluster_bits);
    Err(Error::Unsupported("l2_zero_entry is not built"))
}

//! The first cluster of an image with a backing file (`qcow2.write`; spec lines 25-37 and 249-291 of `qcow2.rst`):
//! the header, the header extensions and the backing file name that follows them.

use crate::{Error, Header};
use alloc::vec::Vec;

/// A backing file to record. The core never opens it: the name is stored as bytes, not null terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backing<'a> {
    /// The backing file name (at most 1023 bytes).
    pub name: &'a [u8],
    /// The backing file format name for the 0xe2792aca extension, if known (for example `qcow2` or `raw`).
    pub format: Option<&'a [u8]>,
}

/// The whole first cluster (`1 << h.cluster_bits` bytes, zero padded) for header `h`: the 104 byte version 3 header,
/// then, when `backing` is given, a backing format extension (if `format` is set), the terminator extension, and the
/// backing file name directly after the extension area. `h.backing_file_offset` and `h.backing_file_size` are
/// overwritten with where the name went; without `backing` they are written as 0.
///
/// # Errors
/// [`Error::Malformed`] when the name is empty or longer than 1023 bytes or everything does not fit in the first
/// cluster; [`Error::TooLarge`] for a format name over 1023 bytes; [`Error::Malformed`] for `cluster_bits` outside 9..=21.
pub fn first_cluster(h: &Header, backing: Option<&Backing<'_>>) -> Result<Vec<u8>, Error> {
    let _ = (h, backing);
    Err(Error::Unsupported("first_cluster is not built"))
}

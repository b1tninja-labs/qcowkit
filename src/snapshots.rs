//! The snapshot table (`qcow2.read`, listing only; `qemuspecs:qcow2@v11.1.4§13`): parse the snapshot entries the header
//! points at. Opening an image with snapshots still goes through `Header::parse`, which refuses them for now.

use crate::{ByteSource, Error, Header};
use alloc::vec::Vec;

/// One snapshot table entry; the fields are the ones the spec defines (the implementer lists them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {}

/// Read the snapshot table at `header.snapshots_offset`, `header.nb_snapshots` entries.
///
/// # Errors
/// [`Error::Malformed`] for a table that breaks the specification, [`Error::TooLarge`] past the caps.
pub fn list<S: ByteSource + ?Sized>(src: &S, header: &Header) -> Result<Vec<Snapshot>, Error> {
    let _ = (src, header);
    Err(Error::Unsupported("snapshots::list is not built"))
}

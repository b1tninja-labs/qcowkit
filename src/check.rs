//! A read-only consistency check in the spirit of `qemu-img check` (`qcow2.read`): walk the L1 and L2 tables and the
//! refcount structures and report what disagrees. It never repairs and never trusts a size from the image.

use crate::{ByteSource, Error};

/// What the check found; the implementer fills in the fields (counts of corruptions and leaks, allocated clusters).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {}

/// Check the image in `src`.
///
/// # Errors
/// The errors of opening the image; findings about its contents are reported in the [`Report`], not as errors.
pub fn check<S: ByteSource + ?Sized>(src: &S) -> Result<Report, Error> {
    let _ = src;
    Err(Error::Unsupported("check::check is not built"))
}

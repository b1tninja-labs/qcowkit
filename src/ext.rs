//! Header extensions and the backing file name (`qcow2.read`; spec lines 249-291).

use crate::{ByteSource, Error, Header};
use alloc::vec::Vec;

/// The header extensions this release reports; unknown types are skipped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extensions {
    /// The backing file format name (type 0xe2792aca), if present.
    pub backing_format: Option<Vec<u8>>,
    /// The external data file name (type 0x44415441), if present; the image is then refused elsewhere.
    pub external_data_file: Option<Vec<u8>>,
}

impl Extensions {
    /// Walk the extension area that follows the header, up to the terminator, bounded by the first cluster.
    ///
    /// # Errors
    /// [`Error::Malformed`] for a length that runs past the first cluster, [`Error::OutOfRange`] from the source.
    pub fn parse<S: ByteSource + ?Sized>(src: &S, header: &Header) -> Result<Self, Error> {
        let _ = (src, header);
        Err(Error::Unsupported("extension parse is not built"))
    }
}

/// The backing file name: stored as bytes, not null terminated, never opened by the core. `None` when the image has no
/// backing file.
///
/// # Errors
/// [`Error::Malformed`] when the name is longer than 1023 bytes or lies outside the first cluster.
pub fn backing_file_name<S: ByteSource + ?Sized>(
    src: &S,
    header: &Header,
) -> Result<Option<Vec<u8>>, Error> {
    let _ = (src, header);
    Err(Error::Unsupported("backing file name is not built"))
}

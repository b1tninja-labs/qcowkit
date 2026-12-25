//! Zstandard decoding (RFC 8878) for compressed clusters of images with the compression type bit
//! (`qcow2.compressed-zstd`). Stub: filled in by the zstd branch.

use crate::error::Error;

/// Decode the Zstandard frame at the start of `input` into exactly `out.len()` bytes. Bytes after the frame are
/// ignored (a compressed cluster is padded to a sector boundary).
///
/// # Errors
/// [`Error::Malformed`] for a corrupt frame or one that does not decode to exactly `out.len()` bytes.
pub fn decompress(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let _ = (input, out);
    Err(Error::Unsupported("zstd decoding"))
}

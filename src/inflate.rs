//! Raw DEFLATE decoding (RFC 1951) for compressed clusters (`qcow2.compressed`). Stub: filled in by the deflate branch.

use crate::error::Error;

/// Decode the raw DEFLATE stream `input` (no zlib or gzip wrapper) into exactly `out.len()` bytes.
///
/// # Errors
/// [`Error::Malformed`] for a corrupt stream or one that does not produce exactly `out.len()` bytes.
pub fn inflate(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let _ = (input, out);
    Err(Error::Unsupported("deflate decoding"))
}

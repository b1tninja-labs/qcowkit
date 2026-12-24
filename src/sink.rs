//! The caller-supplied byte sink for the writer (`qcow2.write`); the write-side twin of [`ByteSource`](crate::ByteSource).

use crate::Error;

/// Random-access, write-only bytes. The writer never asks for a length it has not been told, and never seeks past what
/// it has laid out; a sink may be a file, a buffer or a hash.
pub trait ByteSink {
    /// Write all of `data` at `offset`.
    ///
    /// # Errors
    /// [`Error::Source`] when the sink cannot take the bytes.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), Error>;
}

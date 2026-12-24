//! The caller-supplied byte source, the same shape as `diskkit::ByteSource` (ROADMAP D2).

use crate::Error;

/// Random-access, read-only bytes. Reads are exact: the whole buffer is filled or an error is returned, and no length a
/// source reports sizes an allocation.
pub trait ByteSource {
    /// The length of the source in bytes.
    fn len(&self) -> u64;

    /// Whether the source is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fill `buf` with the bytes starting at `offset`.
    ///
    /// # Errors
    /// [`Error::OutOfRange`] when `offset + buf.len()` is past [`len`](Self::len) or overflows; [`Error::Source`] when
    /// the source cannot deliver bytes it holds.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error>;
}

impl ByteSource for [u8] {
    fn len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let want = buf.len() as u64;
        let out = Error::OutOfRange { offset, len: want };
        let end = offset.checked_add(want).ok_or(out)?;
        if end > ByteSource::len(self) {
            return Err(out);
        }
        let start = usize::try_from(offset).map_err(|_| out)?;
        let end = usize::try_from(end).map_err(|_| out)?;
        buf.copy_from_slice(&self[start..end]);
        Ok(())
    }
}

impl<T: ByteSource + ?Sized> ByteSource for &T {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        (**self).read_at(offset, buf)
    }
}

//! L1 and L2 lookup and reads (`qcow2.read`; spec lines 511-622).

use crate::{ByteSource, Error, Header};

/// What the L1 and L2 tables say about one guest cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterKind {
    /// No host cluster: reads come from the backing file if any, else zeros (the caller handles the backing file).
    Unallocated,
    /// The zero flag is set: reads as zeros whatever the host offset, and the backing file is not consulted.
    Zero,
    /// A standard cluster at this host offset.
    Standard {
        /// Byte offset of the host cluster in the image file.
        host_offset: u64,
    },
}

/// An opened image: the source and its validated header.
#[derive(Debug)]
pub struct Image<S: ByteSource> {
    src: S,
    header: Header,
}

impl<S: ByteSource> Image<S> {
    /// Wrap `src` with an already validated `header` (tests and callers that parsed it themselves).
    pub const fn from_parts(src: S, header: Header) -> Self {
        Self { src, header }
    }

    /// Parse the header of `src` and open it.
    ///
    /// # Errors
    /// Whatever [`Header::parse`] returns.
    pub fn open(src: S) -> Result<Self, Error> {
        let header = Header::parse(&src)?;
        Ok(Self { src, header })
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Look up the guest cluster containing `guest_offset`.
    ///
    /// # Errors
    /// [`Error::OutOfRange`] past the virtual size, [`Error::Malformed`] for a table entry that breaks the
    /// specification, [`Error::Unsupported`] for a compressed cluster.
    pub fn map_cluster(&self, guest_offset: u64) -> Result<ClusterKind, Error> {
        let _ = (&self.src, guest_offset);
        Err(Error::Unsupported("cluster mapping is not built"))
    }

    /// Fill `buf` with the guest bytes at `guest_offset`; unallocated and zero clusters read as zeros here (the backing
    /// file is the caller's concern).
    ///
    /// # Errors
    /// As [`Image::map_cluster`], plus the source's errors.
    pub fn read_at(&self, guest_offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let _ = (guest_offset, buf);
        Err(Error::Unsupported("reads are not built"))
    }
}

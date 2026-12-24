//! The fixed header (`qcow2.read`; spec lines 14-246 of `qcow2.rst`, see `docs/sources.md`).

use crate::{ByteSource, Error};

/// The parsed fixed header of a version 2 or 3 image. Fields are the spec's, in host byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)] // each field is the spec field of the same name
pub struct Header {
    pub version: u32,
    pub backing_file_offset: u64,
    pub backing_file_size: u32,
    pub cluster_bits: u32,
    pub size: u64,
    pub crypt_method: u32,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    pub nb_snapshots: u32,
    pub snapshots_offset: u64,
    pub incompatible_features: u64,
    pub compatible_features: u64,
    pub autoclear_features: u64,
    pub refcount_order: u32,
    pub header_length: u32,
    /// 0 deflate, 1 zstd; 0 when the field is absent.
    pub compression_type: u8,
}

impl Header {
    /// The cluster size in bytes, `1 << cluster_bits`. Only meaningful for a header that [`Header::parse`] accepted.
    #[must_use]
    pub const fn cluster_size(&self) -> u64 {
        1 << self.cluster_bits
    }

    /// Parse and validate the header at offset 0 of `src`.
    ///
    /// # Errors
    /// [`Error::BadMagic`], [`Error::UnsupportedVersion`], [`Error::Malformed`] and [`Error::TooLarge`] for a field
    /// outside the specification or the crate's caps; [`Error::Unsupported`] for an unknown incompatible feature bit.
    pub fn parse<S: ByteSource + ?Sized>(src: &S) -> Result<Self, Error> {
        let _ = src;
        Err(Error::Unsupported("header parse is not built"))
    }
}

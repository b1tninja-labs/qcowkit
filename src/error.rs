//! The one error type of the crate.

use core::fmt;

/// Why a read or a parse failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The range `offset..offset + len` is not inside the source, or its end does not fit in 64 bits.
    OutOfRange {
        /// First byte requested.
        offset: u64,
        /// Number of bytes requested.
        len: u64,
    },
    /// The source holds the bytes but could not deliver them.
    Source,
    /// The first four bytes are not the qcow2 magic.
    BadMagic,
    /// The version is neither 2 nor 3.
    UnsupportedVersion(u32),
    /// A field is outside what the specification allows; the text names the field.
    Malformed(&'static str),
    /// A valid image uses a feature this release refuses; the text names it.
    Unsupported(&'static str),
    /// A count or length exceeds the crate's cap (never an allocation); the text names it.
    TooLarge(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { offset, len } => {
                write!(f, "range of {len} bytes at offset {offset} is out of range")
            }
            Self::Source => f.write_str("the byte source failed to deliver the bytes"),
            Self::BadMagic => f.write_str("not a qcow2 image (bad magic)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported qcow2 version {v}"),
            Self::Malformed(what) => write!(f, "malformed qcow2 image: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported qcow2 feature: {what}"),
            Self::TooLarge(what) => write!(f, "qcow2 limit exceeded: {what}"),
        }
    }
}

impl core::error::Error for Error {}

//! Sans-I/O reader and writer for qcow2 disk images.
//!
//! The caller supplies bytes through [`ByteSource`]; the crate never opens a file, reads a clock or draws randomness.
//! Hostile input fails with an [`Error`], never an abort or an unbounded allocation. The first release refuses
//! encryption, writing extended L2 entries and external data files (ROADMAP D3). Compressed clusters and images
//! with internal snapshots are read: an image with snapshots reads as its active L1 table says, and
//! [`snapshots::list`] names the snapshots.
#![no_std]

extern crate alloc;

pub mod backing;
pub mod check;
pub mod deflate;
pub mod encode;
pub mod error;
pub mod ext;
pub mod header;
pub mod inflate;
pub mod layout;
pub mod mapping;
pub mod refcount;
pub mod sink;
pub mod snapshots;
pub mod source;
pub mod writer;
pub mod zero;
pub mod zstd;

pub use backing::Backing;
pub use error::Error;
pub use header::Header;
pub use layout::{Layout, Params};
pub use mapping::{ClusterKind, Image, SubclusterKind};
pub use sink::ByteSink;
pub use source::ByteSource;
pub use writer::{Options, ZeroClusters, convert, convert_with};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "qcowkit");
    }
}

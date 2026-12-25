//! Hostile images never panic and never size an allocation from the file.

use crate::util::{bytes, convert_image, raw};
use qcowkit::check::{MAX_CLUSTERS, check};
use qcowkit::{ByteSource, Error, Options};

/// A source that claims `len` bytes, reads as zeros past `head`.
struct Sparse {
    head: Vec<u8>,
    len: u64,
}

impl ByteSource for Sparse {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(Error::OutOfRange {
                offset,
                len: buf.len() as u64,
            })?;
        if end > self.len {
            return Err(Error::OutOfRange {
                offset,
                len: buf.len() as u64,
            });
        }
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.head.get(offset as usize + i).copied().unwrap_or(0);
        }
        Ok(())
    }
}

#[test]
fn a_file_with_too_many_clusters_is_refused_not_allocated() {
    let img = convert_image(&raw(512, 4, &[0]), &Options::new(9));
    let src = Sparse {
        head: img.clone(),
        len: (MAX_CLUSTERS + 1) * 512,
    };
    assert!(matches!(check(&src), Err(Error::TooLarge(_))));
    let src = Sparse {
        head: img,
        len: u64::MAX,
    };
    assert!(matches!(check(&src), Err(Error::TooLarge(_))));
}

#[test]
fn every_byte_of_the_header_and_tables_can_be_hostile() {
    let img = convert_image(&raw(512, 200, &[0, 3, 100]), &Options::new(9));
    let junk = bytes(7, 64);
    for at in (0..112).chain(512..1536) {
        for &v in &[0u8, 1, 0x80, 0xff, junk[at % 64]] {
            let mut m = img.clone();
            m[at] = v;
            let _ = check(&m[..]);
        }
    }
}

#[test]
fn truncations_and_garbage_never_panic() {
    let img = convert_image(&raw(512, 200, &[0, 3, 100]), &Options::new(9));
    for len in (0..img.len()).step_by(37) {
        let _ = check(&img[..len]);
    }
    let mut x = 1u64;
    for _ in 0..200 {
        let mut m = img.clone();
        for _ in 0..8 {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let at = (x >> 33) as usize % m.len();
            m[at] = (x >> 17) as u8;
        }
        let _ = check(&m[..]);
    }
}

#[test]
fn a_huge_l1_and_refcount_table_in_a_small_file_is_bounded() {
    let mut img = convert_image(&raw(512, 4, &[0]), &Options::new(9));
    // l1_size = 4 Mi entries (32 MiB, the cap), refcount_table_clusters = 16384 (8 MiB): both far past the file.
    img[36..40].copy_from_slice(&(4u32 << 20).to_be_bytes());
    img[56..60].copy_from_slice(&16384u32.to_be_bytes());
    let r = check(&img[..]);
    if let Ok(r) = r {
        assert!(r.corruptions > 0);
    }
}

#[test]
fn the_metadata_read_cap_stops_a_huge_l1_table() {
    use qcowkit::check::MAX_CLUSTERS;
    // An 8 GiB file of 512-byte clusters (the cluster cap) whose L1 table has 4 Mi entries (the table cap), each naming
    // a different L2 table inside the file: the walk would read 2 GiB of tables, past the 512 MiB cap.
    let mut head = convert_image(&raw(512, 4, &[0]), &Options::new(9));
    head.resize(512 + (4 << 20) * 8, 0);
    head[36..40].copy_from_slice(&(4u32 << 20).to_be_bytes());
    head[40..48].copy_from_slice(&512u64.to_be_bytes());
    for i in 0..(4u64 << 20) {
        let at = 512 + 8 * i as usize;
        head[at..at + 8].copy_from_slice(&(((i + 100_000) * 512) | (1 << 63)).to_be_bytes());
    }
    let src = Sparse {
        head,
        len: MAX_CLUSTERS * 512,
    };
    assert!(matches!(check(&src), Err(Error::TooLarge(_))));
}

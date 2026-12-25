//! Shared helpers: a growable sink, deterministic bytes, and raw access to the structures of an image, written from the
//! spec (`qemuspecs:qcow2@v11.1.4§10`, `§11`) and independent of `qcowkit::check`.

use qcowkit::{ByteSink, Error, Header, Options, convert_with};

#[derive(Default)]
pub struct VecSink(pub Vec<u8>);

impl ByteSink for VecSink {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), Error> {
        let start = usize::try_from(offset).map_err(|_| Error::Source)?;
        let end = start.checked_add(data.len()).ok_or(Error::Source)?;
        if self.0.len() < end {
            self.0.resize(end, 0);
        }
        self.0[start..end].copy_from_slice(data);
        Ok(())
    }
}

pub fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            ((x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8) | 1
        })
        .collect()
}

/// A raw image of `clusters` clusters of `cs` bytes with data in the clusters named.
pub fn raw(cs: usize, clusters: usize, data: &[usize]) -> Vec<u8> {
    let mut r = vec![0u8; cs * clusters];
    for &c in data {
        r[c * cs..(c + 1) * cs].copy_from_slice(&bytes(c as u64 + 1, cs));
    }
    r
}

pub fn convert_image(raw: &[u8], opts: &Options<'_>) -> Vec<u8> {
    let mut s = VecSink::default();
    convert_with(raw, opts, &mut s).unwrap();
    s.0
}

pub fn get64(img: &[u8], at: u64) -> u64 {
    u64::from_be_bytes(img[at as usize..at as usize + 8].try_into().unwrap())
}

pub fn put64(img: &mut [u8], at: u64, v: u64) {
    img[at as usize..at as usize + 8].copy_from_slice(&v.to_be_bytes());
}

pub fn header(img: &[u8]) -> Header {
    Header::parse(img).unwrap()
}

/// The file offset of L1 entry `i`.
pub fn l1_at(img: &[u8], i: u64) -> u64 {
    header(img).l1_table_offset + 8 * i
}

/// The file offset of the L2 entry for guest cluster `g`.
pub fn l2_at(img: &[u8], g: u64) -> u64 {
    let h = header(img);
    let per = h.cluster_size() / 8;
    let l2 = get64(img, l1_at(img, g / per)) & 0x00ff_ffff_ffff_fe00;
    assert_ne!(l2, 0, "guest cluster {g} has no L2 table");
    l2 + 8 * (g % per)
}

/// The host cluster offset of guest cluster `g`.
pub fn host_of(img: &[u8], g: u64) -> u64 {
    get64(img, l2_at(img, g)) & 0x00ff_ffff_ffff_fe00
}

/// The file offset of the 16-bit refcount of host cluster `n` (images with `refcount_order` 4).
pub fn refcount16_at(img: &[u8], n: u64) -> u64 {
    let h = header(img);
    assert_eq!(h.refcount_order, 4);
    let per = h.cluster_size() * 8 / 16;
    let block = get64(img, h.refcount_table_offset + 8 * (n / per));
    assert_ne!(block, 0);
    block + 2 * (n % per)
}

pub fn set_refcount16(img: &mut [u8], n: u64, v: u16) {
    let at = refcount16_at(img, n) as usize;
    img[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

pub fn refcount16(img: &[u8], n: u64) -> u16 {
    let at = refcount16_at(img, n) as usize;
    u16::from_be_bytes([img[at], img[at + 1]])
}

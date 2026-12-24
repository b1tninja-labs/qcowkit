//! Shared helpers: an in-memory sink, a deterministic generator and an independent refcount reader.

use qcowkit::{ByteSink, Error, Header};

/// A growable in-memory sink; a write past the end zero-extends, so a gap shows up as zeros, not as an error.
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

/// xorshift64*, deterministic and dependency free.
pub fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            // Never zero, so a "data" cluster is surely nonzero.
            ((x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8) | 1
        })
        .collect()
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

/// The refcount of host cluster `n`, read straight from the output by the spec's two-level formula (lines 481-490 of
/// `qcow2.rst`), with 16-bit entries; independent of `qcowkit::layout`.
pub fn refcount(image: &[u8], h: &Header, n: u64) -> u16 {
    let cs = h.cluster_size();
    let per_block = cs * 8 / 16;
    let table_index = n / per_block;
    let block_index = n % per_block;
    let table_at = h.refcount_table_offset + table_index * 8;
    if table_index >= u64::from(h.refcount_table_clusters) * cs / 8 {
        return 0;
    }
    let block = be64(&image[table_at as usize..]);
    if block == 0 {
        return 0;
    }
    let at = (block + block_index * 2) as usize;
    u16::from_be_bytes([image[at], image[at + 1]])
}

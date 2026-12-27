//! Refcount block entry widths other than 16 bits (`qcow2.write`; `qemuspecs:qcow2@v11.1.4§1` for `refcount_order` and `§10` for the table and blocks; line numbers below are those of `qcow2.rst` at v11.1.4):
//! `refcount_order` 0 to 6 means 1, 2, 4, 8, 16, 32 or 64 bit entries.

use crate::Error;

/// The largest `refcount_order` the spec allows (line 182).
pub const MAX_REFCOUNT_ORDER: u32 = 6;

/// Entries in one refcount block: `cluster_size * 8 / (1 << order)`.
///
/// Spec line 481 gives `refcount_block_entries = (cluster_size * 8 / refcount_bits)`, and lines 177-182 give
/// `refcount_bits = 1 << refcount_order`.
///
/// # Errors
/// [`Error::Malformed`] when `order` is above [`MAX_REFCOUNT_ORDER`], and [`Error::TooLarge`] when
/// `cluster_size * 8` overflows 64 bits.
pub fn entries_per_block(cluster_size: u64, order: u32) -> Result<u64, Error> {
    if order > MAX_REFCOUNT_ORDER {
        return Err(Error::Malformed("refcount_order"));
    }
    let bits = cluster_size
        .checked_mul(8)
        .ok_or(Error::TooLarge("cluster size in bits overflows 64 bits"))?;
    Ok(bits >> order)
}

/// Fill one refcount block of `1 << order` bit entries (`block.len()` is the cluster size) for block number
/// `block_index`: every cluster below `total_clusters` gets a refcount of 1, the rest 0. Sub-byte widths pack entries
/// least significant bit first within a byte (spec lines 504-508); wider entries are big endian. A tail of `block`
/// that cannot hold a whole entry stays zero.
///
/// # Errors
/// [`Error::Malformed`] when `order` is above [`MAX_REFCOUNT_ORDER`].
pub fn fill_block(
    block: &mut [u8],
    block_index: u64,
    total_clusters: u64,
    order: u32,
) -> Result<(), Error> {
    if order > MAX_REFCOUNT_ORDER {
        return Err(Error::Malformed("refcount_order"));
    }
    block.fill(0);
    // Spec line 481: entries = cluster_size * 8 / refcount_bits; here computed from the slice length, in u64 (a
    // usize is at most 64 bits, and len * 8 saturates rather than wrapping).
    let bits = 1u64 << order;
    let entries = (block.len() as u64).saturating_mul(8) / bits;
    // Spec lines 484-486: the cluster number of entry i is block_index * entries + i. Saturating keeps a first
    // cluster number beyond 2^64 from wrapping: such a block is wholly past the end.
    let first = block_index.saturating_mul(entries);
    let live = total_clusters.saturating_sub(first).min(entries);
    if order >= 3 {
        // Whole bytes per entry: 1, 2, 4 or 8, big endian (the value 1 is the last byte).
        let width = 1usize << (order - 3);
        // live <= block.len() / width, so it fits usize.
        let live = usize::try_from(live).unwrap_or(0);
        for e in block.chunks_exact_mut(width).take(live) {
            e[width - 1] = 1;
        }
    } else {
        // Sub-byte entries: entry i sits at bit (i * bits) % 8 of byte (i * bits) / 8, bit 0 the least significant
        // (spec lines 504-508). live * bits <= block.len() * 8, so the products cannot overflow.
        for i in 0..live {
            let bit = i * bits;
            // bit / 8 < block.len(), so it fits usize.
            let byte = usize::try_from(bit / 8).unwrap_or(usize::MAX);
            if let Some(b) = block.get_mut(byte) {
                *b |= 1 << (bit % 8);
            }
        }
    }
    Ok(())
}

/// Store `value` as entry `index` of a refcount block of `1 << order` bit entries that is zero there (the layout of
/// [`fill_block`]: sub-byte widths least significant bit first, wider entries big endian). Out of range does nothing.
pub(crate) fn set_entry(block: &mut [u8], index: u64, order: u32, value: u64) {
    let bits = 1u64 << order;
    if order >= 3 {
        let width = 1usize << (order - 3);
        let Some(at) = usize::try_from(index)
            .ok()
            .and_then(|i| i.checked_mul(width))
        else {
            return;
        };
        if let Some(e) = block.get_mut(at..at + width) {
            let be = value.to_be_bytes();
            e.copy_from_slice(&be[8 - width..]);
        }
    } else {
        let bit = index.saturating_mul(bits);
        let byte = usize::try_from(bit / 8).unwrap_or(usize::MAX);
        if let Some(b) = block.get_mut(byte) {
            *b |= u8::try_from(value << (bit % 8)).unwrap_or(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::fill_refcount_block;
    use alloc::vec;

    /// Read entry `i` back out, written independently of `fill_block`: spec lines 504-508 (bit 0 least significant
    /// within a byte for sub-byte widths), big endian otherwise.
    fn entry(block: &[u8], i: usize, order: u32) -> u64 {
        let bits = 1usize << order;
        if bits >= 8 {
            let w = bits / 8;
            block[i * w..(i + 1) * w]
                .iter()
                .fold(0u64, |a, &b| (a << 8) | u64::from(b))
        } else {
            let pos = i * bits;
            u64::from((block[pos / 8] >> (pos % 8)) & ((1u8 << bits) - 1))
        }
    }

    #[test]
    fn entries_per_block_by_hand() {
        // 512 byte cluster = 4096 bits.
        let want = [4096u64, 2048, 1024, 512, 256, 128, 64];
        for (order, &w) in (0u32..).zip(want.iter()) {
            assert_eq!(entries_per_block(512, order), Ok(w));
        }
        assert_eq!(entries_per_block(65536, 4), Ok(32768));
        assert_eq!(entries_per_block(1 << 21, 0), Ok(1 << 24));
        assert_eq!(entries_per_block(0, 3), Ok(0));
    }

    #[test]
    fn entries_per_block_errors() {
        assert_eq!(
            entries_per_block(512, 7),
            Err(Error::Malformed("refcount_order"))
        );
        assert_eq!(
            entries_per_block(512, u32::MAX),
            Err(Error::Malformed("refcount_order"))
        );
        assert!(matches!(
            entries_per_block(u64::MAX, 0),
            Err(Error::TooLarge(_))
        ));
        assert!(matches!(
            entries_per_block(1 << 61, 6),
            Err(Error::TooLarge(_))
        ));
        assert_eq!(
            entries_per_block((1 << 61) - 1, 6),
            Ok((((1 << 61) - 1) * 8) >> 6)
        );
    }

    #[test]
    fn every_entry_is_read_back() {
        for order in 0..=6u32 {
            for len in [8usize, 64, 512, 515] {
                let per = (len * 8) >> order;
                for total in [0u64, 1, 2, 7, 8, 9, 63, 64, 65, 100, 4095, 4096, 5000] {
                    for index in [0u64, 1, 2] {
                        let mut b = vec![0xAAu8; len];
                        fill_block(&mut b, index, total, order).unwrap();
                        for i in 0..per {
                            let cluster = index * per as u64 + i as u64;
                            let want = u64::from(cluster < total);
                            assert_eq!(
                                entry(&b, i, order),
                                want,
                                "order {order} len {len} total {total} index {index} i {i}"
                            );
                        }
                        // the odd tail (bytes after the last whole entry) is zero
                        let used = (per << order).div_ceil(8);
                        assert!(b[used..].iter().all(|&x| x == 0), "tail");
                    }
                }
            }
        }
    }

    #[test]
    fn sub_byte_bytes_by_hand() {
        // 1-bit: clusters 0..3 live -> byte 0 = 0b0000_0111 (entry 0 least significant).
        let mut b = [0u8; 4];
        fill_block(&mut b, 0, 3, 0).unwrap();
        assert_eq!(b, [0b0000_0111, 0, 0, 0]);
        // 2-bit: 3 live -> entries 0..3 at bits 0, 2, 4 of byte 0 = 0b0001_0101.
        let mut b = [0u8; 4];
        fill_block(&mut b, 0, 3, 1).unwrap();
        assert_eq!(b, [0b0001_0101, 0, 0, 0]);
        // 4-bit: 3 live -> byte 0 = 0x11, byte 1 = 0x01 (entry 2 is the low nibble).
        let mut b = [0u8; 4];
        fill_block(&mut b, 0, 3, 2).unwrap();
        assert_eq!(b, [0x11, 0x01, 0, 0]);
        // 8, 32, 64 bit
        let mut b = [0u8; 4];
        fill_block(&mut b, 0, 3, 3).unwrap();
        assert_eq!(b, [1, 1, 1, 0]);
        let mut b = [0u8; 16];
        fill_block(&mut b, 0, 2, 5).unwrap();
        assert_eq!(b, [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut b = [0u8; 16];
        fill_block(&mut b, 0, 1, 6).unwrap();
        assert_eq!(b, [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn order_four_matches_the_original() {
        for len in [0usize, 1, 2, 3, 8, 511, 512, 513, 4096] {
            let per = (len / 2) as u64;
            for index in [0u64, 1, 2, 5, u64::MAX / 256, u64::MAX] {
                for total in [0u64, 1, 10, 300, per, per * 2 + 3, u64::MAX] {
                    let mut a = vec![0x55u8; len];
                    let mut b = vec![0x55u8; len];
                    fill_refcount_block(&mut a, index, total);
                    fill_block(&mut b, index, total, 4).unwrap();
                    assert_eq!(a, b, "len {len} index {index} total {total}");
                }
            }
        }
    }

    #[test]
    fn never_panics_and_rejects_bad_orders() {
        for order in 0..=6u32 {
            for len in [0usize, 1, 3, 7, 9, 512] {
                let mut b = vec![0xFFu8; len];
                for (i, t) in [
                    (0, 0),
                    (u64::MAX, u64::MAX),
                    (u64::MAX / 4, u64::MAX),
                    (1, u64::MAX),
                ] {
                    fill_block(&mut b, i, t, order).unwrap();
                }
                fill_block(&mut b, 0, u64::MAX, order).unwrap();
                // all live: every whole entry is 1
                let per = (len * 8) >> order;
                for i in 0..per {
                    assert_eq!(entry(&b, i, order), 1);
                }
            }
        }
        let mut b = [0xFFu8; 8];
        for order in [7u32, 8, u32::MAX] {
            assert_eq!(
                fill_block(&mut b, 0, 1, order),
                Err(Error::Malformed("refcount_order"))
            );
        }
        // a rejected call leaves the block alone
        assert_eq!(b, [0xFF; 8]);
    }
}

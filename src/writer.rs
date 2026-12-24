//! `qcow2.write`: convert a raw image into a qcow2 version 3 image (no compression, encryption, snapshots, backing file
//! or extensions; spec lines 453-622 of `qcow2.rst`, see `docs/sources.md`).
//!
//! Two passes over the raw source, each one cluster at a time: the first counts the allocated clusters and the L2
//! tables that hold them (so [`Layout::plan`] can size the file), the second writes. All-zero clusters are never
//! allocated: they read back as zeros through the unallocated path. The caller supplies the clock-free, random-free
//! inputs; the output is a pure function of the raw bytes and `cluster_bits`.

use crate::encode::{fill_refcount_block, header_v3, l1_entry, l2_entry, refcount_table_entry};
use crate::layout::{Layout, Params};
use crate::{ByteSink, ByteSource, Error, Header};
use alloc::vec;
use alloc::vec::Vec;

/// The sector size qemu keeps virtual sizes in.
const SECTOR: u64 = 512;

/// Convert `raw` (its length rounded up to a multiple of 512 is the virtual size) into a qcow2 v3 image written through `sink`, with clusters of
/// `1 << cluster_bits` bytes. Every cluster of the output file is written exactly once, so the sink ends up with a
/// file of exactly [`Layout::file_len`] bytes.
///
/// Memory is bounded by the cluster size (at most 2 MiB) plus the L1 and refcount tables, which [`Layout::plan`] caps
/// at 32 MiB each; nothing is sized from the contents of `raw`.
///
/// # Errors
/// [`Error::Malformed`] for a `cluster_bits` outside 9 to 21, or when `raw` changes between the two passes;
/// [`Error::TooLarge`] when the image would exceed the layout caps; the source's and the sink's errors.
pub fn convert<S, K>(raw: &S, cluster_bits: u32, sink: &mut K) -> Result<(), Error>
where
    S: ByteSource + ?Sized,
    K: ByteSink + ?Sized,
{
    let raw_len = raw.len();
    // qemu keeps the virtual size in 512-byte sectors and drops a partial last sector, so a size that is not a multiple
    // of 512 would lose its tail when read by qemu (oracle finding, 2026-12-23). Like `qemu-img convert` does for a raw
    // source, round the stored size up to a whole sector; the bytes past `raw_len` read as zeros.
    let virtual_size = raw_len
        .checked_add(SECTOR - 1)
        .ok_or(Error::TooLarge("virtual size"))?
        & !(SECTOR - 1);
    // Validates cluster_bits and the size before anything is allocated.
    Layout::plan(&Params {
        cluster_bits,
        virtual_size,
        l2_tables: 0,
        data_clusters: 0,
    })?;
    let cs = 1usize << cluster_bits;
    let l2_entries = cs / 8;
    let guest_clusters = virtual_size.div_ceil(cs as u64);
    let mut buf = vec![0u8; cs];

    let (l2_tables, data_clusters) = count_allocated(raw, cs, virtual_size, raw_len, &mut buf)?;

    let layout = Layout::plan(&Params {
        cluster_bits,
        virtual_size,
        l2_tables,
        data_clusters,
    })?;

    // Header cluster.
    let header = header_for(&layout, cluster_bits, virtual_size)?;
    let mut cluster = vec![0u8; cs];
    cluster[..104].copy_from_slice(&header_v3(&header));
    sink.write_at(0, &cluster)?;

    // Refcount table, then the blocks it points at.
    let mut table = zeroed(layout.refcount_table_clusters, cs)?;
    for i in 0..layout.refcount_blocks {
        let at = usize::try_from(i * 8).map_err(|_| Error::TooLarge("refcount table"))?;
        let entry = refcount_table_entry(
            layout.refcount_blocks_offset + i * layout.cluster_size,
            cluster_bits,
        )?;
        table[at..at + 8].copy_from_slice(&entry.to_be_bytes());
    }
    sink.write_at(layout.refcount_table_offset, &table)?;
    drop(table);
    for i in 0..layout.refcount_blocks {
        cluster.fill(0);
        fill_refcount_block(&mut cluster, i, layout.total_clusters);
        sink.write_at(
            layout.refcount_blocks_offset + i * layout.cluster_size,
            &cluster,
        )?;
    }

    // Pass 2: L2 tables and data clusters, collecting the L1 table as it goes.
    let mut l1 = zeroed(layout.l1_clusters, cs)?;
    let (mut next_l2, mut next_data) = (0u64, 0u64);
    for group in 0..layout.l1_entries {
        cluster.fill(0); // this group's L2 table
        let mut used = false;
        let first = group * l2_entries as u64;
        for j in 0..(l2_entries as u64).min(guest_clusters.saturating_sub(first)) {
            if !read_cluster(raw, first + j, cs, raw_len, &mut buf)? {
                continue;
            }
            if next_data >= data_clusters {
                return Err(Error::Malformed("the source changed between passes"));
            }
            let host = layout.data_offset + next_data * layout.cluster_size;
            next_data += 1;
            sink.write_at(host, &buf)?;
            let at = usize::try_from(j * 8).map_err(|_| Error::TooLarge("l2 index"))?;
            cluster[at..at + 8].copy_from_slice(&l2_entry(host, cluster_bits)?.to_be_bytes());
            used = true;
        }
        if used {
            if next_l2 >= l2_tables {
                return Err(Error::Malformed("the source changed between passes"));
            }
            let l2_at = layout.l2_offset + next_l2 * layout.cluster_size;
            next_l2 += 1;
            sink.write_at(l2_at, &cluster)?;
            let at = usize::try_from(group * 8).map_err(|_| Error::TooLarge("l1 index"))?;
            l1[at..at + 8].copy_from_slice(&l1_entry(l2_at, cluster_bits)?.to_be_bytes());
        }
    }
    if next_l2 != l2_tables || next_data != data_clusters {
        return Err(Error::Malformed("the source changed between passes"));
    }
    sink.write_at(layout.l1_offset, &l1)
}

/// A zeroed buffer of `clusters` clusters; the count comes from [`Layout::plan`], which caps it.
fn zeroed(clusters: u64, cs: usize) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(clusters)
        .ok()
        .and_then(|c| c.checked_mul(cs))
        .ok_or(Error::TooLarge("table"))?;
    Ok(vec![0u8; len])
}

/// Read guest cluster `idx` of `raw` into `buf` (zero padded past the end of the source); `true` if any byte is nonzero.
fn read_cluster<S: ByteSource + ?Sized>(
    raw: &S,
    idx: u64,
    cs: usize,
    raw_len: u64,
    buf: &mut [u8],
) -> Result<bool, Error> {
    let start = idx * cs as u64; // idx < guest_clusters, which is bounded by the virtual size
    // Past the end of the source (the sector padding) there is nothing to read: zeros.
    let want = usize::try_from(raw_len.saturating_sub(start)).map_or(cs, |rest| rest.min(cs));
    buf[..want].fill(0);
    raw.read_at(start, &mut buf[..want])?;
    buf[want..].fill(0);
    Ok(buf.iter().any(|&b| b != 0))
}

/// Pass 1: the number of L2 tables holding at least one allocated cluster, and the number of allocated clusters.
fn count_allocated<S: ByteSource + ?Sized>(
    raw: &S,
    cs: usize,
    virtual_size: u64,
    raw_len: u64,
    buf: &mut [u8],
) -> Result<(u64, u64), Error> {
    let l2_entries = (cs / 8) as u64;
    let guest_clusters = virtual_size.div_ceil(cs as u64);
    let (mut l2_tables, mut data_clusters) = (0u64, 0u64);
    let mut group_used = false;
    for idx in 0..guest_clusters {
        if idx % l2_entries == 0 {
            l2_tables += u64::from(group_used);
            group_used = false;
        }
        if read_cluster(raw, idx, cs, raw_len, buf)? {
            data_clusters += 1;
            group_used = true;
        }
    }
    Ok((l2_tables + u64::from(group_used), data_clusters))
}

/// The version 3 header for a planned image.
fn header_for(layout: &Layout, cluster_bits: u32, virtual_size: u64) -> Result<Header, Error> {
    let l1_size = u32::try_from(layout.l1_entries).map_err(|_| Error::TooLarge("l1_size"))?;
    let refcount_table_clusters = u32::try_from(layout.refcount_table_clusters)
        .map_err(|_| Error::TooLarge("refcount_table_clusters"))?;
    Ok(Header {
        version: 3,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits,
        size: virtual_size,
        crypt_method: 0,
        l1_size,
        l1_table_offset: layout.l1_offset,
        refcount_table_offset: layout.refcount_table_offset,
        refcount_table_clusters,
        nb_snapshots: 0,
        snapshots_offset: 0,
        incompatible_features: 0,
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4,
        header_length: 104,
        compression_type: 0,
    })
}

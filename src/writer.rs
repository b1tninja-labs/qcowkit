//! `qcow2.write`: convert a raw image into a qcow2 version 3 image (no compression, encryption or snapshots; spec lines
//! 453-622 of `qcow2.rst`, see `docs/sources.md`).
//!
//! Two passes over the raw source, each one cluster at a time: the first counts the allocated clusters and the L2
//! tables that hold them (so [`Layout::plan_with_order`] can size the file), the second writes. All-zero clusters are
//! omitted by default (they read back as zeros through the unallocated path); with a backing file, or on request, they
//! are written as explicit zero clusters instead. The output is a pure function of the raw bytes and the options.

use crate::backing::{Backing, first_cluster};
use crate::encode::{l1_entry, l2_entry, refcount_table_entry};
use crate::layout::{Layout, Params};
use crate::refcount::fill_block;
use crate::zero::l2_zero_entry;
use crate::{ByteSink, ByteSource, Error, Header};
use alloc::vec;
use alloc::vec::Vec;

/// The sector size qemu keeps virtual sizes in.
const SECTOR: u64 = 512;

/// What to do with a cluster of the source that is all zeros.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZeroClusters {
    /// Allocate nothing: the cluster reads as zeros through the unallocated path. Not usable with a backing file.
    Omit,
    /// Write an explicit zero cluster (the zero flag, no host cluster), so the image is complete without its backing
    /// file showing through.
    Flag,
}

/// How to write the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options<'a> {
    /// Cluster size is `1 << cluster_bits`; 9 to 21.
    pub cluster_bits: u32,
    /// A backing file to record (never opened). With one, all-zero clusters are always written as explicit zero
    /// clusters, whatever `zero_clusters` says, because an omitted cluster would read the backing file.
    pub backing: Option<Backing<'a>>,
    /// All-zero clusters.
    pub zero_clusters: ZeroClusters,
    /// Refcount entries are `1 << refcount_order` bits wide; 0 to 6 (qemu's default is 4).
    pub refcount_order: u32,
}

impl Options<'_> {
    /// The defaults [`convert`] uses: no backing file, zero clusters omitted, 16-bit refcounts.
    #[must_use]
    pub const fn new(cluster_bits: u32) -> Self {
        Self {
            cluster_bits,
            backing: None,
            zero_clusters: ZeroClusters::Omit,
            refcount_order: 4,
        }
    }
}

/// Everything pass 2 needs, fixed after pass 1.
struct Plan {
    layout: Layout,
    cs: usize,
    raw_len: u64,
    virtual_size: u64,
    flag_zero: bool,
    l2_tables: u64,
    data_clusters: u64,
}

/// Convert `raw` into a qcow2 v3 image with clusters of `1 << cluster_bits` bytes and the default [`Options`]; see
/// [`convert_with`].
///
/// # Errors
/// As [`convert_with`].
pub fn convert<S, K>(raw: &S, cluster_bits: u32, sink: &mut K) -> Result<(), Error>
where
    S: ByteSource + ?Sized,
    K: ByteSink + ?Sized,
{
    convert_with(raw, &Options::new(cluster_bits), sink)
}

/// Convert `raw` (its length rounded up to a multiple of 512 is the virtual size) into a qcow2 v3 image written
/// through `sink`. Every cluster of the output file is written exactly once, so the sink ends up with a file of exactly
/// [`Layout::file_len`] bytes.
///
/// Memory is bounded by the cluster size (at most 2 MiB) plus the L1 and refcount tables, which [`Layout`] caps; nothing
/// is sized from the contents of `raw`.
///
/// # Errors
/// [`Error::Malformed`] for a `cluster_bits` outside 9 to 21, a `refcount_order` above 6, a backing name that is empty,
/// over 1023 bytes or does not fit the first cluster, or when `raw` changes between the two passes;
/// [`Error::TooLarge`] when the image would exceed the layout caps; the source's and the sink's errors.
pub fn convert_with<S, K>(raw: &S, opts: &Options<'_>, sink: &mut K) -> Result<(), Error>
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
    let params = |l2_tables, data_clusters| Params {
        cluster_bits: opts.cluster_bits,
        virtual_size,
        l2_tables,
        data_clusters,
    };
    // Validates cluster_bits, refcount_order and the size before anything is allocated.
    Layout::plan_with_order(&params(0, 0), opts.refcount_order)?;
    let cs = 1usize << opts.cluster_bits;
    let flag_zero = opts.zero_clusters == ZeroClusters::Flag || opts.backing.is_some();
    let mut buf = vec![0u8; cs];
    let (l2_tables, data_clusters) =
        count_allocated(raw, cs, virtual_size, raw_len, flag_zero, &mut buf)?;
    let layout = Layout::plan_with_order(&params(l2_tables, data_clusters), opts.refcount_order)?;
    let plan = Plan {
        layout,
        cs,
        raw_len,
        virtual_size,
        flag_zero,
        l2_tables,
        data_clusters,
    };
    write_front(sink, &plan, opts)?;
    write_mappings(raw, sink, &plan, opts.cluster_bits, &mut buf)
}

/// The header cluster, the refcount table and the refcount blocks.
fn write_front<K: ByteSink + ?Sized>(
    sink: &mut K,
    plan: &Plan,
    opts: &Options<'_>,
) -> Result<(), Error> {
    let (layout, cs) = (&plan.layout, plan.cs);
    let header = header_for(layout, opts, plan.virtual_size)?;
    sink.write_at(0, &first_cluster(&header, opts.backing.as_ref())?)?;

    let mut table = zeroed(layout.refcount_table_clusters, cs)?;
    for i in 0..layout.refcount_blocks {
        let at = usize::try_from(i * 8).map_err(|_| Error::TooLarge("refcount table"))?;
        let entry = refcount_table_entry(
            layout.refcount_blocks_offset + i * layout.cluster_size,
            opts.cluster_bits,
        )?;
        table[at..at + 8].copy_from_slice(&entry.to_be_bytes());
    }
    sink.write_at(layout.refcount_table_offset, &table)?;
    drop(table);
    let mut block = vec![0u8; cs];
    for i in 0..layout.refcount_blocks {
        fill_block(&mut block, i, layout.total_clusters, opts.refcount_order)?;
        sink.write_at(
            layout.refcount_blocks_offset + i * layout.cluster_size,
            &block,
        )?;
    }
    Ok(())
}

/// Pass 2: L2 tables and data clusters, collecting the L1 table as it goes, then the L1 table.
fn write_mappings<S, K>(
    raw: &S,
    sink: &mut K,
    plan: &Plan,
    cluster_bits: u32,
    buf: &mut [u8],
) -> Result<(), Error>
where
    S: ByteSource + ?Sized,
    K: ByteSink + ?Sized,
{
    let (layout, cs) = (&plan.layout, plan.cs);
    let l2_entries = (cs / 8) as u64;
    let guest_clusters = plan.virtual_size.div_ceil(cs as u64);
    let mut l1 = zeroed(layout.l1_clusters, cs)?;
    let mut l2 = vec![0u8; cs];
    let (mut next_l2, mut next_data) = (0u64, 0u64);
    for group in 0..layout.l1_entries {
        l2.fill(0);
        let mut used = false;
        let first = group * l2_entries;
        for j in 0..l2_entries.min(guest_clusters.saturating_sub(first)) {
            let entry = if read_cluster(raw, first + j, cs, plan.raw_len, buf)? {
                if next_data >= plan.data_clusters {
                    return Err(Error::Malformed("the source changed between passes"));
                }
                let host = layout.data_offset + next_data * layout.cluster_size;
                next_data += 1;
                sink.write_at(host, buf)?;
                l2_entry(host, cluster_bits)?
            } else if plan.flag_zero {
                l2_zero_entry(None, cluster_bits)?
            } else {
                continue;
            };
            let at = usize::try_from(j * 8).map_err(|_| Error::TooLarge("l2 index"))?;
            l2[at..at + 8].copy_from_slice(&entry.to_be_bytes());
            used = true;
        }
        if used {
            if next_l2 >= plan.l2_tables {
                return Err(Error::Malformed("the source changed between passes"));
            }
            let l2_at = layout.l2_offset + next_l2 * layout.cluster_size;
            next_l2 += 1;
            sink.write_at(l2_at, &l2)?;
            let at = usize::try_from(group * 8).map_err(|_| Error::TooLarge("l1 index"))?;
            l1[at..at + 8].copy_from_slice(&l1_entry(l2_at, cluster_bits)?.to_be_bytes());
        }
    }
    if next_l2 != plan.l2_tables || next_data != plan.data_clusters {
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
    flag_zero: bool,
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
        } else if flag_zero {
            group_used = true; // an explicit zero cluster needs its L2 table
        }
    }
    Ok((l2_tables + u64::from(group_used), data_clusters))
}

/// The version 3 header for a planned image.
fn header_for(layout: &Layout, opts: &Options<'_>, virtual_size: u64) -> Result<Header, Error> {
    let l1_size = u32::try_from(layout.l1_entries).map_err(|_| Error::TooLarge("l1_size"))?;
    let refcount_table_clusters = u32::try_from(layout.refcount_table_clusters)
        .map_err(|_| Error::TooLarge("refcount_table_clusters"))?;
    Ok(Header {
        version: 3,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits: opts.cluster_bits,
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
        refcount_order: opts.refcount_order,
        header_length: 104,
        compression_type: 0,
    })
}

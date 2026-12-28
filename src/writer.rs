//! `qcow2.write` and `qcow2.write-compressed`: convert a raw image into a qcow2 version 3 image (no encryption or
//! snapshots; spec lines 453-622 of `qcow2.rst`, see `docs/sources.md`).
//!
//! Two passes over the raw source, each one cluster at a time: the first counts the allocated clusters and the L2
//! tables that hold them (so [`Layout::plan_with_order`] can size the file), the second writes. All-zero clusters are
//! omitted by default (they read back as zeros through the unallocated path); with a backing file, or on request, they
//! are written as explicit zero clusters instead. The output is a pure function of the raw bytes and the options.
//!
//! With [`Options::compress`] a cluster is stored as a raw DEFLATE stream (`qemuspecs:qcow2@v11.1.4§11`, compression
//! type 0 of `§2`) when that takes fewer 512-byte sectors than a cluster has. Such a span is not cluster aligned: the
//! data area is a run of sector-granular spans, a standard cluster starting at the next cluster boundary. Every host
//! cluster a span touches has its refcount raised once per span (`§10`, as `check.rs` counts them and as qemu does), so
//! the refcount blocks are produced in the second pass, in step with the spans, one block at a time. Both passes place
//! the spans with the same packer and compress with the same encoder, so the placement is the same in both.

use crate::backing::{Backing, first_cluster};
use crate::deflate::Deflater;
use crate::encode::{compressed_entry, l1_entry, l2_entry, refcount_table_entry};
use crate::layout::{Layout, Params};
use crate::refcount::{MAX_REFCOUNT_ORDER, entries_per_block, set_entry};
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
    /// Store a cluster as a compressed (raw DEFLATE) cluster when its compressed form needs fewer 512-byte sectors than
    /// a cluster has, and as a standard cluster otherwise. Refused with [`Error::Unsupported`] for a `refcount_order`
    /// of 0: a host cluster shared by two compressed clusters needs a refcount of 2. With a backing file the all-zero
    /// clusters stay explicit zero clusters and the rest may be compressed; the writer never writes extended L2 entries.
    pub compress: bool,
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
            compress: false,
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
    compress: bool,
    l2_tables: u64,
    /// Host clusters the data area spans, the layout's `data_clusters`.
    data_clusters: u64,
    /// Bytes of the data area up to the end of its last span.
    data_bytes: u64,
}

/// The unit a compressed span is counted in (`qemuspecs:qcow2@v11.1.4§11`: 512-byte sectors).
const SECTOR_BYTES: usize = 512;

/// Where the packer put one cluster of the data area: bytes from the start of the data area, and the first and last
/// host cluster (counted from the data area) the span touches.
#[derive(Clone, Copy)]
struct Span {
    offset: u64,
    first: u64,
    last: u64,
}

/// Places standard clusters and compressed spans in the data area.
///
/// A standard cluster starts at the next cluster boundary; a compressed span starts at the next sector boundary and
/// shares the host cluster it starts in with the spans before it. Each such sharing raises that cluster's refcount, so
/// when the count would pass what `refcount_order` can hold the span starts at the next cluster boundary instead.
/// `qemuspecs:qcow2@v11.1.4§10` and `§11`.
struct Packer {
    cs: u64,
    cluster_bits: u32,
    max_refcount: u64,
    /// Bytes placed so far (a multiple of 512).
    cursor: u64,
    /// The refcount the cluster holding the end of the last span has.
    last_count: u64,
    /// Compressed spans must end below this offset, so that the descriptor can hold their offset once the metadata in
    /// front of the data area is added (it is far smaller than half the range).
    compressed_limit: u64,
}

impl Packer {
    fn new(cluster_bits: u32, refcount_order: u32) -> Self {
        let x = 62 - (cluster_bits - 8);
        Self {
            cs: 1 << cluster_bits,
            cluster_bits,
            max_refcount: if refcount_order >= MAX_REFCOUNT_ORDER {
                u64::MAX
            } else {
                (1u64 << (1u32 << refcount_order)) - 1
            },
            cursor: 0,
            last_count: 0,
            compressed_limit: (1u64 << x.min(56)) / 2,
        }
    }

    /// A standard cluster.
    fn standard(&mut self) -> Span {
        let offset = self.cursor.next_multiple_of(self.cs);
        self.cursor = offset + self.cs;
        self.last_count = 1;
        let first = offset >> self.cluster_bits;
        Span {
            offset,
            first,
            last: first,
        }
    }

    /// A compressed span of `len` bytes (a whole number of sectors is reserved); `None` when the descriptor could not
    /// hold its offset, in which case nothing is placed.
    fn compressed(&mut self, len: usize) -> Option<(Span, u64)> {
        let sectors = len.div_ceil(SECTOR_BYTES) as u64;
        let bytes = sectors * SECTOR_BYTES as u64;
        let mut offset = self.cursor;
        if offset % self.cs != 0 && self.last_count >= self.max_refcount {
            offset = offset.next_multiple_of(self.cs);
        }
        if offset + bytes > self.compressed_limit {
            return None;
        }
        let shared = offset % self.cs != 0;
        let (first, last) = (
            offset >> self.cluster_bits,
            (offset + bytes - 1) >> self.cluster_bits,
        );
        self.last_count = if shared && first == last {
            self.last_count + 1
        } else {
            1
        };
        self.cursor = offset + bytes;
        Some((
            Span {
                offset,
                first,
                last,
            },
            sectors,
        ))
    }

    /// The host clusters the data area spans.
    fn clusters(&self) -> u64 {
        self.cursor.div_ceil(self.cs)
    }
}

/// What a source cluster becomes.
enum Stored {
    /// A standard cluster.
    Standard(Span),
    /// A compressed span of this many sectors, its bytes in the encoder's output buffer.
    Compressed(Span, u64),
}

/// The encoder and its output buffer, when compression is on.
struct Compressor {
    deflater: Deflater,
    out: Vec<u8>,
}

impl Compressor {
    /// Compress `data` if that leaves the cluster at least a sector smaller; the stream is then in `self.out`.
    fn try_compress(&mut self, data: &[u8]) -> bool {
        self.out.clear();
        self.deflater
            .compress(data, data.len() - SECTOR_BYTES, &mut self.out)
    }
}

/// Decide what cluster `buf` (non-zero) becomes and place it; both passes call this, so they place alike.
fn place(packer: &mut Packer, comp: Option<&mut Compressor>, buf: &[u8]) -> Stored {
    if let Some(c) = comp {
        if buf.len() > SECTOR_BYTES && c.try_compress(buf) {
            if let Some((span, sectors)) = packer.compressed(c.out.len()) {
                return Stored::Compressed(span, sectors);
            }
        }
    }
    Stored::Standard(packer.standard())
}

/// Writes the refcount blocks as the data area fills: the metadata clusters in front of it have a refcount of 1, a
/// data cluster has the number of spans that touch it.
struct RefWriter {
    block: Vec<u8>,
    per_block: u64,
    order: u32,
    /// The next cluster whose refcount is to be stored.
    next: u64,
    total: u64,
    blocks_offset: u64,
    cs: u64,
    written: u64,
    /// The data cluster still open for more spans (its number counted from the data area) and its count so far.
    open: Option<(u64, u64)>,
    /// The next data cluster no span has touched yet.
    touched: u64,
}

impl RefWriter {
    fn new<K: ByteSink + ?Sized>(sink: &mut K, layout: &Layout, order: u32) -> Result<Self, Error> {
        let cs = layout.cluster_size;
        let mut w = Self {
            block: vec![0u8; usize::try_from(cs).map_err(|_| Error::TooLarge("cluster"))?],
            per_block: entries_per_block(cs, order)?,
            order,
            next: 0,
            total: layout.total_clusters,
            blocks_offset: layout.refcount_blocks_offset,
            cs,
            written: 0,
            open: None,
            touched: 0,
        };
        for _ in 0..layout.data_offset / cs {
            w.push(sink, 1)?;
        }
        Ok(w)
    }

    fn push<K: ByteSink + ?Sized>(&mut self, sink: &mut K, count: u64) -> Result<(), Error> {
        if self.next >= self.total {
            return Err(Error::Malformed("the source changed between passes"));
        }
        let index = self.next % self.per_block;
        set_entry(&mut self.block, index, self.order, count);
        self.next += 1;
        if index + 1 == self.per_block {
            self.flush(sink)?;
        }
        Ok(())
    }

    fn flush<K: ByteSink + ?Sized>(&mut self, sink: &mut K) -> Result<(), Error> {
        sink.write_at(self.blocks_offset + self.written * self.cs, &self.block)?;
        self.written += 1;
        self.block.fill(0);
        Ok(())
    }

    /// A span touches data clusters `first..=last`; spans arrive in order and only the first cluster can be shared.
    fn touch<K: ByteSink + ?Sized>(&mut self, sink: &mut K, span: Span) -> Result<(), Error> {
        match self.open {
            Some((c, n)) if c == span.first => self.open = Some((c, n + 1)),
            Some((c, n)) if c < span.first && span.first == self.touched => {
                self.push(sink, n)?;
                self.open = Some((span.first, 1));
            }
            None if span.first == 0 => self.open = Some((0, 1)),
            _ => return Err(Error::Malformed("the source changed between passes")),
        }
        for k in span.first + 1..=span.last {
            if let Some((_, n)) = self.open {
                self.push(sink, n)?;
            }
            self.open = Some((k, 1));
        }
        self.touched = span.last + 1;
        Ok(())
    }

    /// Store the last open cluster, check that all `data_clusters` were touched and that the layout's refcount blocks
    /// are all written.
    fn finish<K: ByteSink + ?Sized>(
        &mut self,
        sink: &mut K,
        data_clusters: u64,
        blocks: u64,
    ) -> Result<(), Error> {
        if let Some((_, n)) = self.open.take() {
            self.push(sink, n)?;
        }
        if self.touched != data_clusters || self.next != self.total {
            return Err(Error::Malformed("the source changed between passes"));
        }
        if self.next % self.per_block != 0 {
            self.flush(sink)?;
        }
        if self.written != blocks {
            return Err(Error::Malformed("refcount block count"));
        }
        Ok(())
    }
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
    if opts.compress && opts.refcount_order == 0 {
        // A host cluster shared by two compressed clusters has a refcount of 2 (spec §10), which 1-bit entries cannot hold.
        return Err(Error::Unsupported(
            "compressed clusters need a refcount_order of at least 1",
        ));
    }
    let cs = 1usize << opts.cluster_bits;
    let flag_zero = opts.zero_clusters == ZeroClusters::Flag || opts.backing.is_some();
    let mut buf = vec![0u8; cs];
    let mut compress = opts.compress;
    let counted = loop {
        let mut comp = compress.then(|| Compressor {
            deflater: Deflater::new(),
            out: Vec::with_capacity(cs),
        });
        let counted = count_allocated(
            raw,
            opts,
            virtual_size,
            raw_len,
            flag_zero,
            comp.as_mut(),
            &mut buf,
        )?;
        // A span that straddles a cluster boundary can touch more host clusters than there are mapped clusters; the
        // layout would refuse that when every L2 table is full. Then, and only then, nothing is compressed.
        if compress && counted.data_clusters > counted.l2_tables.saturating_mul(cs as u64 / 8) {
            compress = false;
            continue;
        }
        break counted;
    };
    let layout = Layout::plan_with_order(
        &params(counted.l2_tables, counted.data_clusters),
        opts.refcount_order,
    )?;
    let plan = Plan {
        layout,
        cs,
        raw_len,
        virtual_size,
        flag_zero,
        compress,
        l2_tables: counted.l2_tables,
        data_clusters: counted.data_clusters,
        data_bytes: counted.data_bytes,
    };
    write_front(sink, &plan, opts)?;
    write_mappings(raw, sink, &plan, opts, &mut buf)
}

/// The header cluster and the refcount table (the refcount blocks follow the data, in [`write_mappings`]).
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
    sink.write_at(layout.refcount_table_offset, &table)
}

/// Pass 2: L2 tables and data clusters, collecting the L1 table as it goes, then the L1 table.
fn write_mappings<S, K>(
    raw: &S,
    sink: &mut K,
    plan: &Plan,
    opts: &Options<'_>,
    buf: &mut [u8],
) -> Result<(), Error>
where
    S: ByteSource + ?Sized,
    K: ByteSink + ?Sized,
{
    let cluster_bits = opts.cluster_bits;
    let (layout, cs) = (&plan.layout, plan.cs);
    let mut packer = Packer::new(cluster_bits, opts.refcount_order);
    let mut comp = plan.compress.then(|| Compressor {
        deflater: Deflater::new(),
        out: Vec::with_capacity(cs),
    });
    let mut refs = RefWriter::new(sink, layout, opts.refcount_order)?;
    // Bytes of the data area written so far; a gap before a span (after a compressed span, up to the next cluster
    // boundary) is written as zeros so that the file has no hole.
    let mut written = 0u64;
    let zeros = vec![0u8; cs];
    let l2_entries = (cs / 8) as u64;
    let guest_clusters = plan.virtual_size.div_ceil(cs as u64);
    let mut l1 = zeroed(layout.l1_clusters, cs)?;
    let mut l2 = vec![0u8; cs];
    let mut next_l2 = 0u64;
    for group in 0..layout.l1_entries {
        l2.fill(0);
        let mut used = false;
        let first = group * l2_entries;
        for j in 0..l2_entries.min(guest_clusters.saturating_sub(first)) {
            let entry = if read_cluster(raw, first + j, cs, plan.raw_len, buf)? {
                let stored = place(&mut packer, comp.as_mut(), buf);
                let (span, sectors) = match stored {
                    Stored::Standard(span) => (span, 0),
                    Stored::Compressed(span, sectors) => (span, sectors),
                };
                if packer.cursor > plan.data_bytes {
                    return Err(Error::Malformed("the source changed between passes"));
                }
                zero_fill(sink, layout.data_offset, &mut written, span.offset, &zeros)?;
                let host = layout.data_offset + span.offset;
                refs.touch(sink, span)?;
                if let (Some(c), true) = (comp.as_mut(), sectors > 0) {
                    c.out.resize(
                        usize::try_from(sectors * SECTOR_BYTES as u64)
                            .map_err(|_| Error::TooLarge("cluster"))?,
                        0,
                    );
                    sink.write_at(host, &c.out)?;
                    written = span.offset + sectors * SECTOR_BYTES as u64;
                    compressed_entry(host, sectors, cluster_bits)?
                } else {
                    sink.write_at(host, buf)?;
                    written = span.offset + cs as u64;
                    l2_entry(host, cluster_bits)?
                }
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
    if next_l2 != plan.l2_tables || packer.cursor != plan.data_bytes {
        return Err(Error::Malformed("the source changed between passes"));
    }
    // The last host cluster of the data area is filled up with zeros after a compressed span.
    let end = plan.data_clusters * layout.cluster_size;
    zero_fill(sink, layout.data_offset, &mut written, end, &zeros)?;
    refs.finish(sink, plan.data_clusters, layout.refcount_blocks)?;
    sink.write_at(layout.l1_offset, &l1)
}

/// Write zeros over the data area from byte `*written` to byte `to` (`zeros` is one cluster of them).
fn zero_fill<K: ByteSink + ?Sized>(
    sink: &mut K,
    base: u64,
    written: &mut u64,
    to: u64,
    zeros: &[u8],
) -> Result<(), Error> {
    while *written < to {
        let n = usize::try_from(to - *written).map_or(zeros.len(), |n| n.min(zeros.len()));
        sink.write_at(base + *written, &zeros[..n])?;
        *written += n as u64;
    }
    Ok(())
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

/// What pass 1 found.
struct Counted {
    l2_tables: u64,
    data_clusters: u64,
    data_bytes: u64,
}

/// Pass 1: the number of L2 tables holding at least one allocated cluster, and the extent of the data area, placed
/// exactly as pass 2 will place it.
fn count_allocated<S: ByteSource + ?Sized>(
    raw: &S,
    opts: &Options<'_>,
    virtual_size: u64,
    raw_len: u64,
    flag_zero: bool,
    mut comp: Option<&mut Compressor>,
    buf: &mut [u8],
) -> Result<Counted, Error> {
    let cs = buf.len();
    let l2_entries = (cs / 8) as u64;
    let guest_clusters = virtual_size.div_ceil(cs as u64);
    let mut packer = Packer::new(opts.cluster_bits, opts.refcount_order);
    let mut l2_tables = 0u64;
    let mut group_used = false;
    for idx in 0..guest_clusters {
        if idx % l2_entries == 0 {
            l2_tables += u64::from(group_used);
            group_used = false;
        }
        if read_cluster(raw, idx, cs, raw_len, buf)? {
            place(&mut packer, comp.as_deref_mut(), buf);
            group_used = true;
        } else if flag_zero {
            group_used = true; // an explicit zero cluster needs its L2 table
        }
    }
    Ok(Counted {
        l2_tables: l2_tables + u64::from(group_used),
        data_clusters: packer.clusters(),
        data_bytes: packer.cursor,
    })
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

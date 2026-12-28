//! A read-only consistency check in the spirit of `qemu-img check` (`qcow2.read`): walk the L1 and L2 tables and the
//! refcount structures and report what disagrees. It never repairs and never trusts a size from the image.
//!
//! The specification (`qemuspecs:qcow2@v11.1.4§10` for refcounts, `§11` for L1 and L2 tables, `§1` for the header) does
//! not define a "check". This one is built from the invariants those sections state:
//!
//! * with an external data file (incompatible bit 2, `§1`) the clusters of the *data file* "are not refcounted": an L2
//!   entry then names a data file offset, which must equal the guest offset, takes no reference and is not looked up in
//!   this file (the check reads the metadata file only and never needs the data source). The same entry is still
//!   counted in [`Report::data_clusters`]. A compressed descriptor is a corruption there. See "External data files"
//!   below;
//! * every cluster of the file has a refcount (`§10`), and the refcount of a cluster is the number of references to it:
//!   the header cluster, the refcount table, each refcount block, the L1 table, each L2 table, and each L1/L2 entry that
//!   names a host cluster (a zero cluster that keeps a host offset, a preallocation, counts, `§11`);
//! * a refcount table entry and an L1 entry are cluster aligned with reserved bits 0 (`§10`, `§11`), an L2 entry's
//!   standard descriptor likewise, and the zero flag is 0 in version 2 images (`§11`); host offset 0 with the copied bit
//!   is only for external data files (`§11`);
//! * a structure must lie in the file, and a cluster belongs to at most one metadata structure (a second claim on an
//!   L2 table, refcount block, table or header cluster is a corruption, the claim is not counted and the structure is
//!   not walked again);
//! * the snapshot table and each snapshot's L1 table are walked like the active one (`§13`): the table's clusters and
//!   each snapshot's L1 table count one reference, an L2 table counts one per L1 entry that names it (a snapshot shares
//!   the active image's), and the clusters an L2 table names count once per walk of it. The copied bit is not checked
//!   through a snapshot's L1 table ("doesn't need to be accurate in inactive L1 tables", `§13`);
//! * the copied bit means "refcount exactly one" (`§11`), so a copied entry whose cluster has another refcount is wrong.
//!
//! A stored refcount below the computed one is a corruption (the cluster could be reused while referenced); above it a
//! leak (space that is never freed, harmless to the guest). That is the distinction `qemu-img check` makes with the
//! same two words, and the counts here are per cluster or per bad entry, as its are.
//!
//! # Limits
//!
//! Memory is a pair of per-cluster arrays (5 bytes a cluster) sized from the *file length*, never from a header field,
//! and two buffers of one cluster (at most 2 MiB each). The check refuses with [`Error::TooLarge`] a file of more than
//! [`MAX_CLUSTERS`] clusters (`2^24`: 80 MiB of counters) and stops, with the same error, after reading more than
//! [`MAX_METADATA_BYTES`] bytes of metadata (`2^29`). Every table walked is capped by the header caps (L1 32 MiB,
//! refcount table 8 MiB) and every table or block is read at most once, so the work is linear in the bytes read.
//!
//! # External data files
//!
//! `qemu-img check` on such an image counts the refcounts of the metadata file only, and its `allocated-clusters` counts
//! L2 entries that map a guest cluster. This check does the same for the invariants it can state from the specification:
//! the data file's clusters take no references (`§1`: "clusters in the external data file are not refcounted"), so
//! `referenced_clusters` and the leak/corruption comparison cover the metadata file alone; an allocated standard
//! descriptor (host offset nonzero, or zero with the copied bit) whose offset differs from its guest offset
//! (`§1`: "must match the guest offset"), a compressed descriptor and an internal snapshot are corruptions. Whether the
//! data file is present, long enough or holds the right bytes is not checked: this crate never sees it here.
//!
//! A compressed cluster (`§11`) references every host cluster its data may span: the descriptor gives the offset of the
//! data, unaligned, and the number of 512-byte sectors it runs through, so the range is at most two clusters and a bit
//! more, and each cluster it touches gains one reference, as `qemu-img check` counts them. Two compressed clusters that
//! share a host cluster give it two. The data itself is not decompressed. Images with Extended L2 Entries (`§12`) are
//! not walked specially by this check.

use crate::refcount::entries_per_block;
use crate::{ByteSource, Error, Header};
use alloc::vec;
use alloc::vec::Vec;

/// The most clusters the check tracks: `2^24` (a 1 TiB file with 64 KiB clusters).
pub const MAX_CLUSTERS: u64 = 1 << 24;
/// The most metadata bytes (L1, L2, refcount table and blocks) the check reads before giving up: `2^29`.
pub const MAX_METADATA_BYTES: u64 = 1 << 29;

/// What the check found. Counts of clusters are of host clusters unless said otherwise.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The dirty bit (`§1`, incompatible bit 0) was set: refcounts may be stale by the writer's own account.
    pub dirty: bool,
    /// Clusters in the file: `ceil(file length / cluster size)`.
    pub host_clusters: u64,
    /// In-file clusters whose stored refcount is above 0.
    pub allocated_clusters: u64,
    /// In-file clusters that something references (computed refcount above 0).
    pub referenced_clusters: u64,
    /// L2 entries that map a guest cluster to a host cluster (standard, no zero flag).
    pub data_clusters: u64,
    /// L2 entries with a compressed descriptor (bit 62, `§11`).
    pub compressed_clusters: u64,
    /// Things that are wrong: a reference outside the file, misaligned or reserved bits in a table entry, a metadata
    /// cluster claimed twice or overlapping another structure, a refcount below the number of references, a copied
    /// bit on a cluster whose refcount is not 1, a table cut short by the end of the file. One per bad entry or cluster.
    pub corruptions: u64,
    /// Clusters whose stored refcount is above the number of references, including any refcount above 0 for a cluster
    /// nothing uses and for a cluster past the end of the file.
    pub leaks: u64,
}

impl Report {
    /// No corruption and no leak.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.corruptions == 0 && self.leaks == 0
    }
}

/// The cap on one snapshot's L1 table, the same 32 MB the header applies to the active one (`§1`, `l1_size`).
const MAX_L1_BYTES: u64 = 32 << 20;

/// Bits 9-55 of a table entry (`§10`, `§11`).
const OFFSET_MASK: u64 = ((1u64 << 56) - 1) & !((1u64 << 9) - 1);
/// L1 entry bits 0-8 and 56-62 (`§11`).
const L1_RESERVED: u64 = ((1u64 << 9) - 1) | (0x7f << 56);
/// Standard descriptor bits 1-8 and 56-61 (`§11`).
const L2_RESERVED: u64 = (((1u64 << 9) - 1) & !1) | (0x3f << 56);
const L2_COMPRESSED: u64 = 1 << 62;
const COPIED: u64 = 1 << 63;
const ZERO: u64 = 1;

// Per-cluster role, low nibble of `kind`; a metadata role is claimed once.
const HEADER: u8 = 1;
const REFTABLE: u8 = 2;
const REFBLOCK: u8 = 3;
const L1: u8 = 4;
const L2: u8 = 5;
/// The snapshot table (`§13`).
const SNAPTAB: u8 = 6;
const DATA: u8 = 7;
const ROLE: u8 = 0x0f;
/// Some entry that references this cluster has the copied bit.
const F_COPIED: u8 = 0x20;
/// The refcount block that covers this cluster was read.
const F_COVERED: u8 = 0x40;
/// This cluster is a refcount block that has been read.
const F_READ: u8 = 0x80;

struct Walk<'a, S: ByteSource + ?Sized> {
    src: &'a S,
    len: u64,
    cs: u64,
    cb: u32,
    n: u64,
    version: u32,
    /// The image has an external data file (`§1`, incompatible bit 2): L2 entries name data file offsets, not clusters of
    /// this file.
    external: bool,
    /// The guest cluster index of the first entry of the L2 table being walked (an external data file's offsets must
    /// equal the guest offsets).
    l2_first: u64,
    refs: Vec<u32>,
    kind: Vec<u8>,
    bytes: u64,
    /// Walking a snapshot's L1 table (`§13`): the copied bit "doesn't need to be accurate in inactive L1 tables", an L2
    /// table the active table also uses is shared, not a second claim, and nothing here counts as a guest data cluster.
    snapshot: bool,
    rep: Report,
}

fn ix(c: u64) -> usize {
    usize::try_from(c).unwrap_or(usize::MAX)
}

fn be64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_be_bytes(a)
}

/// Entry `j` of a refcount block, read by hand from `§10`: widths of 8 bits and more are big endian, narrower ones sit
/// least significant bit first in a byte.
fn stored(block: &[u8], j: u64, order: u32) -> u64 {
    let bits = 1u64 << order;
    if bits >= 8 {
        let w = ix(bits / 8);
        let at = ix(j).saturating_mul(w);
        block
            .get(at..at.saturating_add(w))
            .map_or(0, |s| s.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)))
    } else {
        let pos = j * bits;
        let byte = block.get(ix(pos / 8)).copied().unwrap_or(0);
        u64::from((byte >> (pos % 8)) & ((1u8 << bits) - 1))
    }
}

/// How many entries of a refcount block from entry `from` on are nonzero (entries past the end of the file).
fn nonzero_from(block: &[u8], from: u64, epb: u64, order: u32) -> u64 {
    let bits = 1u64 << order;
    if bits >= 8 {
        let w = ix(bits / 8);
        return block
            .chunks_exact(w)
            .take(ix(epb))
            .skip(ix(from))
            .filter(|c| c.iter().any(|&b| b != 0))
            .count() as u64;
    }
    let mut count = 0;
    let mut j = from;
    // Entry by entry up to a byte boundary, then a byte at a time, skipping zero bytes.
    while j < epb && (j * bits) % 8 != 0 {
        count += u64::from(stored(block, j, order) != 0);
        j += 1;
    }
    let per_byte = 8 / bits;
    while j < epb {
        let byte = block.get(ix(j * bits / 8)).copied().unwrap_or(0);
        if byte != 0 {
            for k in 0..per_byte.min(epb - j) {
                count += u64::from(stored(block, j + k, order) != 0);
            }
        }
        j += per_byte;
    }
    count
}

impl<S: ByteSource + ?Sized> Walk<'_, S> {
    /// Read the cluster at `off` (or what of it the file holds) into `buf`; the number of bytes read, 0 past the end.
    fn read(&mut self, buf: &mut [u8], off: u64) -> Result<usize, Error> {
        if off >= self.len {
            return Ok(0);
        }
        let avail = ix((self.len - off).min(self.cs));
        self.bytes += avail as u64;
        if self.bytes > MAX_METADATA_BYTES {
            return Err(Error::TooLarge(
                "check read more than 2^29 bytes of metadata",
            ));
        }
        self.src.read_at(off, &mut buf[..avail])?;
        Ok(avail)
    }

    fn role(&self, c: u64) -> u8 {
        self.kind.get(ix(c)).map_or(0, |k| k & ROLE)
    }

    /// Claim cluster `c` for a metadata structure: it must be in the file and unclaimed. A failure is one corruption.
    fn claim(&mut self, c: u64, role: u8) -> bool {
        if c >= self.n || self.role(c) != 0 {
            self.rep.corruptions += 1;
            return false;
        }
        self.kind[ix(c)] |= role;
        self.refs[ix(c)] = 1;
        true
    }

    /// One reference from an L2 entry to the host cluster `c`; a metadata cluster cannot also be data.
    fn claim_data(&mut self, c: u64, copied: bool) {
        if c >= self.n || (1..DATA).contains(&self.role(c)) {
            self.rep.corruptions += 1;
            return;
        }
        let (k, r) = (&mut self.kind[ix(c)], &mut self.refs[ix(c)]);
        *k |= DATA;
        if copied {
            *k |= F_COPIED;
        }
        *r = r.saturating_add(1);
    }

    /// `count` clusters from `first`, each a claim.
    fn claim_range(&mut self, first: u64, count: u64, role: u8) {
        for k in 0..count {
            self.claim(first.saturating_add(k), role);
        }
    }

    /// The host cluster a table entry names, or `None` (one corruption) when its offset is not cluster aligned.
    fn aligned(&mut self, off: u64) -> Option<u64> {
        if off & (self.cs - 1) != 0 {
            self.rep.corruptions += 1;
            return None;
        }
        Some(off >> self.cb)
    }

    /// Compare the refcount block `block`, whose first entry is cluster `base`, with the computed refcounts.
    fn compare_block(&mut self, block: &[u8], base: u64, epb: u64, order: u32) {
        let inside = self.n.saturating_sub(base).min(epb);
        for j in 0..inside {
            let cl = ix(base + j);
            let have = stored(block, j, order);
            let (want, flags) = (u64::from(self.refs[cl]), self.kind[cl]);
            self.kind[cl] |= F_COVERED;
            self.rep.allocated_clusters += u64::from(have > 0);
            if have > want {
                self.rep.leaks += 1;
            } else if have < want {
                self.rep.corruptions += 1;
            }
            // The copied bit says "refcount exactly one" (`§11`); a separate finding, as in qemu-img.
            if flags & F_COPIED != 0 && have != 1 {
                self.rep.corruptions += 1;
            }
        }
        // Entries past the end of the file: anything nonzero is a refcount for a cluster that does not exist.
        self.rep.leaks += nonzero_from(block, inside, epb, order);
    }

    /// Claim the L1 table of `entries` entries at `off` and walk it: each entry's L2 table and what that names.
    fn walk_l1(
        &mut self,
        off: u64,
        entries: u64,
        buf: &mut [u8],
        buf2: &mut [u8],
    ) -> Result<(), Error> {
        let per = self.cs / 8;
        let clusters = (entries * 8).div_ceil(self.cs);
        self.claim_range(off >> self.cb, clusters, L1);
        for k in 0..clusters {
            let got = self.read(buf, off + k * self.cs)?;
            let left = ix((entries - k * per).min(per));
            for (i, e) in buf[..got].chunks_exact(8).take(left).enumerate() {
                // L1 entry `k * per + i` covers `cs / 8` guest clusters (`§11`).
                self.l2_first = (k * per + i as u64).saturating_mul(per);
                self.l1_entry(be64(e), buf2)?;
            }
        }
        Ok(())
    }

    /// The snapshot table at `table_off` (`§13`: its clusters count one reference) and each snapshot's L1 table, walked
    /// in snapshot mode (see [`Walk::snapshot`]).
    fn walk_snapshots(
        &mut self,
        snaps: &[crate::snapshots::Snapshot],
        table_off: u64,
        buf: &mut [u8],
        buf2: &mut [u8],
    ) -> Result<(), Error> {
        if snaps.is_empty() {
            return Ok(());
        }
        let table_bytes: u64 = snaps
            .iter()
            .map(|s| {
                let body =
                    40 + u64::from(s.extra_data_size) + s.id.len() as u64 + s.name.len() as u64;
                body.div_ceil(8) * 8
            })
            .sum();
        self.claim_range(table_off >> self.cb, table_bytes.div_ceil(self.cs), SNAPTAB);
        self.snapshot = true;
        for s in snaps {
            if u64::from(s.l1_size) * 8 > MAX_L1_BYTES {
                return Err(Error::TooLarge(
                    "snapshot l1_size above 32 MB of L1 entries",
                ));
            }
            self.walk_l1(s.l1_table_offset, u64::from(s.l1_size), buf, buf2)?;
        }
        self.snapshot = false;
        Ok(())
    }

    /// One reference from an L1 entry to the L2 table at cluster `c`. In a snapshot's L1 table an L2 table already
    /// claimed by an L2 reference is shared (`§13`: creating a snapshot "the refcount of all L2 tables and clusters
    /// reachable from this L1 table must be increased"), so it gains a reference; anywhere else a second claim is a
    /// corruption. The table is walked again either way, as `qemu-img check` does: each walk references the clusters
    /// it names once more.
    fn claim_l2(&mut self, c: u64) -> bool {
        if self.snapshot && c < self.n && self.role(c) == L2 {
            self.refs[ix(c)] = self.refs[ix(c)].saturating_add(1);
            return true;
        }
        self.claim(c, L2)
    }

    fn l1_entry(&mut self, v: u64, buf: &mut [u8]) -> Result<(), Error> {
        if v == 0 || v == COPIED {
            return Ok(());
        }
        if v & L1_RESERVED != 0 {
            // One finding; the offset bits are still followed, as qemu-img does, so the table is not also a leak.
            self.rep.corruptions += 1;
        }
        let off = v & OFFSET_MASK;
        if off == 0 {
            return Ok(());
        }
        let Some(c) = self.aligned(off) else {
            return Ok(());
        };
        if !self.claim_l2(c) {
            return Ok(());
        }
        if v & COPIED != 0 && !self.snapshot {
            self.kind[ix(c)] |= F_COPIED;
        }
        let got = self.read(buf, off)?;
        if got < ix(self.cs) {
            self.rep.corruptions += 1; // the table is cut short by the end of the file
        }
        for (i, e) in buf[..got].chunks_exact(8).enumerate() {
            self.l2_entry(be64(e), self.l2_first + i as u64);
        }
        Ok(())
    }

    /// A compressed descriptor (`§11`): one reference to every host cluster the data may span.
    fn compressed_entry(&mut self, e: u64) {
        // `§11`: the copied bit is 0 for compressed clusters.
        if e & COPIED != 0 && !self.snapshot {
            self.rep.corruptions += 1;
        }
        // `§11`: x = 62 - (cluster_bits - 8); bits 0 to x-1 are the offset, which must not use bits above 55.
        let x = 62 - (self.cb - 8);
        let host = e & ((1u64 << x) - 1);
        if host >> 56 != 0 {
            self.rep.corruptions += 1;
            return;
        }
        let sectors = ((e >> x) & ((1u64 << (62 - x)) - 1)) + 1;
        // The data starts at `host` and its sectors end at a multiple of 512 past the sector holding `host`.
        let end = (host & !511) + sectors * 512;
        if !self.snapshot {
            self.rep.compressed_clusters += 1;
        }
        for c in (host >> self.cb)..=((end - 1) >> self.cb) {
            self.claim_data(c, false);
        }
    }

    /// An L2 entry of an image with an external data file (`§1` bit 2, `§11`): `guest` is the guest cluster index. The
    /// data file's clusters are not refcounted and not part of this file, so nothing is claimed.
    fn external_l2_entry(&mut self, e: u64, guest: u64) {
        if e == 0 {
            return;
        }
        // "neither compressed clusters nor internal snapshots are supported".
        if e & L2_COMPRESSED != 0 {
            self.rep.corruptions += 1;
            return;
        }
        if e & L2_RESERVED != 0 || (e & ZERO != 0 && self.version < 3) {
            self.rep.corruptions += 1;
        }
        let host = e & OFFSET_MASK;
        // `§11`: "The offset may only be 0 with bit 63 set ... when an external data file is used", so an allocated
        // descriptor is a nonzero offset or the copied bit. A zero cluster's offset is not read.
        if e & ZERO != 0 {
            return;
        }
        if host == 0 && e & COPIED == 0 {
            return;
        }
        if host != guest.saturating_mul(self.cs) {
            self.rep.corruptions += 1; // `§1`: "must match the guest offset"
        }
        if !self.snapshot {
            self.rep.data_clusters += 1;
        }
    }

    fn l2_entry(&mut self, e: u64, guest: u64) {
        if self.external {
            self.external_l2_entry(e, guest);
            return;
        }
        if e == 0 {
            return;
        }
        if e & L2_COMPRESSED != 0 {
            self.compressed_entry(e);
            return;
        }
        if e & L2_RESERVED != 0 || (e & ZERO != 0 && self.version < 3) {
            // One finding; the offset bits are still followed (as qemu-img does), so the cluster is not also a leak.
            self.rep.corruptions += 1;
        }
        let host = e & OFFSET_MASK;
        if host & (self.cs - 1) != 0 {
            self.rep.corruptions += 1;
            return;
        }
        if host == 0 {
            if e & COPIED != 0 {
                self.rep.corruptions += 1; // offset 0 with the copied bit is for external data files only
            }
            return;
        }
        if e & ZERO == 0 && !self.snapshot {
            self.rep.data_clusters += 1;
        }
        self.claim_data(host >> self.cb, e & COPIED != 0 && !self.snapshot);
    }
}

/// Check the image in `src`.
///
/// # Errors
/// The errors of opening the image; [`Error::TooLarge`] when the file has more than [`MAX_CLUSTERS`] clusters or the
/// walk reads more than [`MAX_METADATA_BYTES`]; the source's errors.
/// Findings about its contents are reported in the [`Report`], not as errors.
pub fn check<S: ByteSource + ?Sized>(src: &S) -> Result<Report, Error> {
    let h = &Header::parse(src)?;
    let (cb, cs, len) = (h.cluster_bits, h.cluster_size(), src.len());
    let n = len.div_ceil(cs);
    if n > MAX_CLUSTERS {
        return Err(Error::TooLarge("check: file has more than 2^24 clusters"));
    }
    let count = ix(n);
    let order = h.refcount_order;
    let epb = entries_per_block(cs, order)?;
    let mut w = Walk {
        src,
        len,
        cs,
        cb,
        n,
        version: h.version,
        external: h.has_external_data_file(),
        l2_first: 0,
        refs: vec![0u32; count],
        kind: vec![0u8; count],
        bytes: 0,
        snapshot: false,
        rep: Report {
            dirty: h.incompatible_features & 1 != 0,
            host_clusters: n,
            ..Report::default()
        },
    };
    let mut buf = vec![0u8; ix(cs)];
    let mut buf2 = vec![0u8; ix(cs)];

    // The header cluster (`§1`); the file is at least the header long, so cluster 0 exists.
    w.claim(0, HEADER);

    // The refcount table and the refcount blocks it names (`§10`).
    let rt_clusters = u64::from(h.refcount_table_clusters);
    w.claim_range(h.refcount_table_offset >> cb, rt_clusters, REFTABLE);
    for k in 0..rt_clusters {
        let got = w.read(&mut buf, h.refcount_table_offset + k * cs)?;
        for e in buf[..got].chunks_exact(8) {
            let off = be64(e);
            if off == 0 {
                continue;
            }
            if let Some(c) = w.aligned(off) {
                if w.claim(c, REFBLOCK) && off.checked_add(cs).is_none_or(|end| end > len) {
                    w.rep.corruptions += 1; // the block is cut short by the end of the file
                }
            }
        }
    }

    // The L1 table, each L2 table and the clusters they map (`§11`).
    w.walk_l1(h.l1_table_offset, u64::from(h.l1_size), &mut buf, &mut buf2)?;

    // The snapshot table and each snapshot's L1 table (`§13`); the header's L1 table above is the active one.
    w.walk_snapshots(
        &crate::snapshots::list(src, h)?,
        h.snapshots_offset,
        &mut buf,
        &mut buf2,
    )?;

    // The stored refcounts against the computed ones.
    let per = cs / 8;
    for k in 0..rt_clusters {
        let got = w.read(&mut buf, h.refcount_table_offset + k * cs)?;
        for (i, e) in buf[..got].chunks_exact(8).enumerate() {
            let off = be64(e);
            let c = off >> cb;
            let usable = off != 0
                && off & (cs - 1) == 0
                && off.checked_add(cs).is_some_and(|end| end <= len)
                && w.kind
                    .get(ix(c))
                    .is_some_and(|&f| f & ROLE == REFBLOCK && f & F_READ == 0);
            if !usable {
                continue;
            }
            w.kind[ix(c)] |= F_READ;
            let base = (k * per + i as u64) * epb;
            if w.read(&mut buf2, off)? < ix(cs) {
                continue;
            }
            w.compare_block(&buf2, base, epb, order);
        }
    }
    // Clusters of the file that no refcount block covers have a refcount of 0 (`§10`).
    for c in 0..count {
        if w.kind[c] & F_COVERED == 0 && w.refs[c] > 0 {
            w.rep.corruptions += 1;
        }
    }
    w.rep.referenced_clusters = w.refs.iter().filter(|&&r| r > 0).count() as u64;
    Ok(w.rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Header, Options, ZeroClusters, convert_with};

    #[derive(Default)]
    struct Sink(Vec<u8>);
    impl crate::ByteSink for Sink {
        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), Error> {
            let start = ix(offset);
            if self.0.len() < start + data.len() {
                self.0.resize(start + data.len(), 0);
            }
            self.0[start..start + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    fn image(order: u32, zero: bool) -> Vec<u8> {
        let mut raw = vec![0u8; 512 * 40];
        for i in [0usize, 1, 5, 6, 30] {
            raw[i * 512..(i + 1) * 512].fill(0x5a);
        }
        let mut o = Options::new(9);
        o.refcount_order = order;
        if zero {
            o.zero_clusters = ZeroClusters::Flag;
        }
        let mut s = Sink::default();
        convert_with(&raw[..], &o, &mut s).unwrap();
        s.0
    }

    #[test]
    fn writer_output_is_clean() {
        for order in 0..=6 {
            for zero in [false, true] {
                let img = image(order, zero);
                let r = check(&img[..]).unwrap();
                assert!(r.is_clean(), "order {order} zero {zero}: {r:?}");
                assert_eq!(r.host_clusters, img.len() as u64 / 512);
                assert_eq!(r.referenced_clusters, r.host_clusters);
                assert_eq!(r.allocated_clusters, r.host_clusters);
                assert_eq!(r.data_clusters, 5);
            }
        }
    }

    #[test]
    fn stored_reads_every_width_by_hand() {
        // 1-bit: bit 0 is entry 0.
        assert_eq!(stored(&[0b0000_0101], 2, 0), 1);
        assert_eq!(stored(&[0b0000_0101], 1, 0), 0);
        // 2-bit: entries 0..4 of 0b11_10_01_00 are 0, 1, 2, 3.
        assert_eq!(stored(&[0b1110_0100], 3, 1), 3);
        assert_eq!(stored(&[0b1110_0100], 2, 1), 2);
        // 4-bit: low nibble first.
        assert_eq!(stored(&[0xa5], 0, 2), 5);
        assert_eq!(stored(&[0xa5], 1, 2), 0xa);
        assert_eq!(stored(&[1, 2, 3, 4], 1, 4), 0x0304);
        assert_eq!(stored(&[0, 0, 0, 7], 0, 5), 7);
        assert_eq!(stored(&[0, 0, 0, 0, 0, 0, 1, 0], 0, 6), 256);
        assert_eq!(stored(&[1], 5, 4), 0); // out of the slice: 0, no panic
    }

    #[test]
    fn nonzero_counts_the_tail() {
        for order in 0..=6u32 {
            let block = [0xffu8; 64];
            let epb = (64u64 * 8) >> order;
            for from in [0, 1, 3, epb / 2, epb - 1, epb] {
                let want = (from..epb)
                    .filter(|&j| stored(&block, j, order) != 0)
                    .count() as u64;
                assert_eq!(
                    nonzero_from(&block, from, epb, order),
                    want,
                    "{order} {from}"
                );
            }
        }
    }

    #[test]
    fn hostile_headers_never_panic() {
        let img = image(4, false);
        let h = Header::parse(&img[..]).unwrap();
        assert!(h.l1_size > 0);
        for at in 36..60 {
            for v in [0u8, 1, 0x7f, 0xff] {
                let mut m = img.clone();
                m[at] = v;
                let _ = check(&m[..]);
            }
        }
        for len in [0, 1, 71, 72, 103, 104, 105, 511, 512, 1000] {
            let _ = check(&img[..len.min(img.len())]);
        }
    }
}

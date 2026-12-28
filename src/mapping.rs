//! L1 and L2 lookup and reads (`qcow2.read`; `qemuspecs:qcow2@v11.1.4§11`; line numbers below are those of `qcow2.rst` at v11.1.4).

use crate::{ByteSource, Error, Header, inflate, zstd};
use alloc::vec;
use alloc::vec::Vec;

/// What the L1 and L2 tables say about one guest cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterKind {
    /// No host cluster: reads come from the backing file if any, else zeros (the caller handles the backing file).
    Unallocated,
    /// The zero flag is set: reads as zeros whatever the host offset, and the backing file is not consulted.
    Zero,
    /// A standard cluster at this host offset.
    Standard {
        /// Byte offset of the host cluster in the image file.
        host_offset: u64,
    },
    /// A compressed cluster (`qemuspecs:qcow2@v11.1.4§11`, bit 62): the cluster's data is compressed in the host
    /// bytes `host_offset..host_offset + size`.
    Compressed {
        /// Byte offset in the image file of the compressed data; usually not aligned to a sector or a cluster.
        host_offset: u64,
        /// The bytes the descriptor says the compressed data may span, through the end of its last 512-byte sector:
        /// `(additional sectors + 1) * 512 - (host_offset % 512)`. The data itself ends earlier.
        size: u64,
    },
}

/// What the tables say about one subcluster (`Image::map_subcluster`). Without Extended L2 Entries the subcluster is
/// the whole cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubclusterKind {
    /// Not allocated and not marked zero: the backing file's data if any (the caller's concern), else zeros.
    Unallocated,
    /// Reads as zeros; the backing file is not consulted.
    Zero,
    /// Allocated; `host_offset` is the byte offset in the image file of the start of this subcluster.
    Standard {
        /// Byte offset of the start of the subcluster in the image file.
        host_offset: u64,
    },
    /// The cluster is compressed (`qemuspecs:qcow2@v11.1.4§12` says compressed clusters have no subclusters, so every
    /// subcluster of the cluster reports this); the fields are those of [`ClusterKind::Compressed`].
    Compressed {
        /// Byte offset in the image file of the compressed data.
        host_offset: u64,
        /// The bytes the descriptor says the compressed data may span.
        size: u64,
    },
}

/// The result of walking the tables for one guest cluster.
enum Located {
    Unallocated,
    Compressed {
        host: u64,
        size: u64,
    },
    Standard {
        host: u64,
        zero_flag: bool,
        bitmap: u64,
    },
}

/// A set of all 32 subclusters, as the `u32` halves of the bitmap (`qemuspecs:qcow2@v11.1.4§12¶8`).
const ALL_SUBCLUSTERS: u32 = u32::MAX;

/// Split the subcluster bitmap into (allocation bits 0-31, zero bits 32-63), `qemuspecs:qcow2@v11.1.4§12¶8`.
#[allow(clippy::cast_possible_truncation)] // each half is exactly 32 bits
const fn split_bitmap(bitmap: u64) -> (u32, u32) {
    (bitmap as u32, (bitmap >> 32) as u32)
}

/// The data source of an image that has no external data file: it holds nothing and is never read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoDataFile;

impl ByteSource for NoDataFile {
    fn len(&self) -> u64 {
        0
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        Err(Error::OutOfRange {
            offset,
            len: buf.len() as u64,
        })
    }
}

/// The refusal of an image that needs its external data file when none was supplied.
const NEEDS_DATA_SOURCE: &str =
    "external data file: supply the data source with Image::open_with_data_file";

/// An opened image: the source and its validated header, and for an image with an external data file (incompatible
/// bit 2, `qemuspecs:qcow2@v11.1.4§1`) the caller's second source holding the guest clusters. The core never opens
/// files: the name in the header extension ([`crate::ext::external_data_file_name`]) is the caller's to resolve.
#[derive(Debug)]
pub struct Image<S: ByteSource, D: ByteSource = NoDataFile> {
    src: S,
    data: Option<D>,
    header: Header,
}

impl<S: ByteSource> Image<S> {
    /// Wrap `src` with an already validated `header` (tests and callers that parsed it themselves). An image whose
    /// header names an external data file cannot be read through this; see [`Image::from_parts_with_data_file`].
    pub const fn from_parts(src: S, header: Header) -> Self {
        Self {
            src,
            data: None,
            header,
        }
    }

    /// Parse the header of `src` and open it.
    ///
    /// # Errors
    /// Whatever [`Header::parse`] returns, and [`Error::Unsupported`] naming the external data file when the image
    /// has one (incompatible bit 2): such an image needs [`Image::open_with_data_file`].
    pub fn open(src: S) -> Result<Self, Error> {
        let header = Header::parse(&src)?;
        if header.has_external_data_file() {
            return Err(Error::Unsupported(NEEDS_DATA_SOURCE));
        }
        Ok(Self {
            src,
            data: None,
            header,
        })
    }
}

impl<S: ByteSource, D: ByteSource> Image<S, D> {
    /// Wrap `src` and `data` with an already validated `header`.
    pub const fn from_parts_with_data_file(src: S, data: D, header: Header) -> Self {
        Self {
            src,
            data: Some(data),
            header,
        }
    }

    /// Parse the header of `src` and open the image whose guest clusters are in `data`, the external data file
    /// (`qemuspecs:qcow2@v11.1.4§1`, incompatible bit 2). `src` holds the qcow2 metadata only; every cluster that
    /// the L2 tables map is read from `data` at the offset the descriptor gives, which equals the guest offset.
    /// The file's name is [`crate::ext::external_data_file_name`]; resolving it is the caller's.
    ///
    /// # Errors
    /// Whatever [`Header::parse`] returns; [`Error::Unsupported`] when the image has no external data file (use
    /// [`Image::open`]).
    pub fn open_with_data_file(src: S, data: D) -> Result<Self, Error> {
        let header = Header::parse(&src)?;
        if !header.has_external_data_file() {
            return Err(Error::Unsupported(
                "image has no external data file; use Image::open",
            ));
        }
        Ok(Self::from_parts_with_data_file(src, data, header))
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Look up the guest cluster containing `guest_offset`.
    ///
    /// With Extended L2 Entries (`qemuspecs:qcow2@v11.1.4§12`) a cluster is described by 32 subclusters; the result is
    /// the common state when all of them agree (all allocated: [`ClusterKind::Standard`]; all reading as zeros:
    /// [`ClusterKind::Zero`]; none allocated and none zero: [`ClusterKind::Unallocated`]). A cluster whose subclusters
    /// differ cannot be one [`ClusterKind`] and is [`Error::Unsupported`]; use [`Image::map_subcluster`] for those.
    ///
    /// # Errors
    /// [`Error::OutOfRange`] past the virtual size, [`Error::Malformed`] for a table entry (a compressed descriptor
    /// included) that breaks the specification, [`Error::Unsupported`] for a cluster of mixed subclusters.
    pub fn map_cluster(&self, guest_offset: u64) -> Result<ClusterKind, Error> {
        let (host, bitmap) = match self.locate(guest_offset)? {
            Located::Unallocated => return Ok(ClusterKind::Unallocated),
            Located::Compressed { host, size } => {
                return Ok(ClusterKind::Compressed {
                    host_offset: host,
                    size,
                });
            }
            Located::Standard {
                zero_flag: true, ..
            } => return Ok(ClusterKind::Zero),
            Located::Standard {
                host,
                zero_flag: false,
                bitmap,
            } => (host, bitmap),
        };
        if !self.header.has_extended_l2() {
            return self.standard_or_unallocated(host);
        }
        let (alloc, zero) = split_bitmap(bitmap);
        if alloc == ALL_SUBCLUSTERS {
            self.checked_host(host)?;
            Ok(ClusterKind::Standard { host_offset: host })
        } else if zero == ALL_SUBCLUSTERS {
            Ok(ClusterKind::Zero)
        } else if alloc == 0 && zero == 0 {
            Ok(ClusterKind::Unallocated)
        } else {
            Err(Error::Unsupported(
                "subclusters of one cluster differ (use map_subcluster)",
            ))
        }
    }

    /// Look up the subcluster containing `guest_offset`: the unit that is allocated independently, whose size is
    /// [`Header::subcluster_size`]. Without Extended L2 Entries that unit is the whole cluster and the answer is
    /// [`Image::map_cluster`]'s, with `host_offset` moved to the byte of the unit that `guest_offset` rounds down to
    /// (the unit start).
    ///
    /// A subcluster whose allocation bit is clear and whose zero bit is clear is [`SubclusterKind::Unallocated`]: the
    /// specification sends such reads to the backing file (`qemuspecs:qcow2@v11.1.4§12¶8`), which this crate does not
    /// read, so [`Image::read_at`] returns zeros for it.
    ///
    /// # Errors
    /// As [`Image::map_cluster`], and [`Error::Malformed`] for a subcluster marked both allocated and zero or an
    /// allocated subcluster in a cluster with host offset 0.
    pub fn map_subcluster(&self, guest_offset: u64) -> Result<SubclusterKind, Error> {
        if !self.header.has_extended_l2() {
            return Ok(match self.map_cluster(guest_offset)? {
                ClusterKind::Unallocated => SubclusterKind::Unallocated,
                ClusterKind::Zero => SubclusterKind::Zero,
                ClusterKind::Standard { host_offset } => SubclusterKind::Standard { host_offset },
                ClusterKind::Compressed { host_offset, size } => {
                    SubclusterKind::Compressed { host_offset, size }
                }
            });
        }
        let (host, bitmap) = match self.locate(guest_offset)? {
            Located::Unallocated => return Ok(SubclusterKind::Unallocated),
            Located::Compressed { host, size } => {
                return Ok(SubclusterKind::Compressed {
                    host_offset: host,
                    size,
                });
            }
            Located::Standard { host, bitmap, .. } => (host, bitmap),
        };
        let (alloc, zero) = split_bitmap(bitmap);
        let sub_size = self.header.subcluster_size();
        // `u32` bit index of the subcluster: bit x is subcluster x (§12¶8, "Bits are assigned starting from the least
        // significant one"). The index is below 32 because the cluster offset is below the cluster size.
        let index = (guest_offset & (self.header.cluster_size() - 1)) / sub_size;
        let bit = 1u32 << index;
        if alloc & bit != 0 {
            let start = host
                .checked_add(index * sub_size)
                .ok_or(Error::Malformed("subcluster host offset"))?;
            self.checked_host(start)?;
            Ok(SubclusterKind::Standard { host_offset: start })
        } else if zero & bit != 0 {
            Ok(SubclusterKind::Zero)
        } else {
            Ok(SubclusterKind::Unallocated)
        }
    }

    /// The standard-descriptor reading of a host offset in an image without Extended L2 Entries.
    fn standard_or_unallocated(&self, host: u64) -> Result<ClusterKind, Error> {
        if host == 0 && !self.header.has_external_data_file() {
            // Lines 592-595: offset 0 with bit 63 clear is unallocated; offset 0 with bit 63 set is only allowed with
            // an external data file. `locate` has already rejected the second case, and with an external data file
            // it returns offset 0 only for the allocated guest cluster 0.
            return Ok(ClusterKind::Unallocated);
        }
        self.checked_host(host)?;
        Ok(ClusterKind::Standard { host_offset: host })
    }

    /// A cluster (or subcluster) may be cut short at the end of the file (a sparse tail); only its start must be
    /// inside. With an external data file the clusters are in the data source; a mapping asked for without one
    /// (`from_parts`) has nothing to check against.
    fn checked_host(&self, host: u64) -> Result<(), Error> {
        let len = if self.header.has_external_data_file() {
            match &self.data {
                Some(d) => d.len(),
                None => return Ok(()),
            }
        } else {
            self.src.len()
        };
        if host >= len {
            return Err(Error::Malformed("host cluster outside the source"));
        }
        Ok(())
    }

    /// The offset of the L2 table for `l1_index`, or `None` when the L1 entry says there is none.
    fn l2_table_offset(&self, l1_index: u64, cluster_size: u64) -> Result<Option<u64>, Error> {
        let h = &self.header;
        let l1_pos = h
            .l1_table_offset
            .checked_add(
                l1_index
                    .checked_mul(ENTRY_SIZE)
                    .ok_or(Error::Malformed("L1 entry offset"))?,
            )
            .ok_or(Error::Malformed("L1 entry offset"))?;
        let l1 = self.entry(l1_pos, "L1 entry outside the source")?;

        // Spec lines 546-559 (L1 entry): bits 0-8 and 56-62 are reserved and set to 0; bits 9-55 are the L2 table
        // offset; bit 63 is the refcount-one flag and carries no mapping.
        if l1 & L1_RESERVED != 0 {
            return Err(Error::Malformed("reserved bits set in an L1 entry"));
        }
        let l2_off = l1 & OFFSET_MASK;
        if l2_off == 0 {
            // Lines 550-554: offset 0 means the L2 table and every cluster it describes are unallocated.
            return Ok(None);
        }
        // Lines 550-552: aligned to a cluster boundary.
        if l2_off & (cluster_size - 1) != 0 {
            return Err(Error::Malformed("L2 table offset not cluster aligned"));
        }
        // Lines 518-519: an L2 table is exactly one cluster; it must lie inside the source.
        let l2_end = l2_off
            .checked_add(cluster_size)
            .ok_or(Error::Malformed("L2 table offset"))?;
        if l2_end > self.src.len() {
            return Err(Error::Malformed("L2 table outside the source"));
        }
        Ok(Some(l2_off))
    }

    /// Walk L1 and L2 for the cluster containing `guest_offset` and validate the descriptor.
    fn locate(&self, guest_offset: u64) -> Result<Located, Error> {
        let h = &self.header;
        if guest_offset >= h.size {
            return Err(Error::OutOfRange {
                offset: guest_offset,
                len: 1,
            });
        }
        // Spec line 41: cluster_bits is at least 9. The upper bound only keeps the shifts below defined; the
        // header parser applies the crate's own cap.
        if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&h.cluster_bits) {
            return Err(Error::Malformed("cluster_bits"));
        }
        let extended = h.has_extended_l2();
        // `qemuspecs:qcow2@v11.1.4§1`: an image with Extended L2 Entries has cluster_bits of at least 14 (a header
        // from `Image::from_parts` is not validated, so check it here too).
        if extended && h.cluster_bits < 14 {
            return Err(Error::Malformed("cluster_bits below 14 with extended L2"));
        }
        let cluster_size = 1u64 << h.cluster_bits;
        // Spec lines 534-540: l2_entries = cluster_size / sizeof(uint64_t); with Extended L2 Entries the entry is
        // 128 bits (`qemuspecs:qcow2@v11.1.4§12¶3`): l2_entries = cluster_size / (2 * sizeof(uint64_t)). Either way
        // the table is exactly one cluster (§11).
        let l2_entry_size = if extended { 2 * ENTRY_SIZE } else { ENTRY_SIZE };
        let l2_entries = cluster_size / l2_entry_size;
        let cluster_index = guest_offset >> h.cluster_bits;
        let l2_index = cluster_index % l2_entries;
        let l1_index = cluster_index / l2_entries;
        // Spec lines 511-622 are silent on an l1_index at or past l1_size (the header says only that l1_size is the
        // number of entries, line 70); the spec gives no "unallocated" reading for it, so it is Malformed.
        if l1_index >= u64::from(h.l1_size) {
            return Err(Error::Malformed("L1 index past l1_size"));
        }

        let Some(l2_off) = self.l2_table_offset(l1_index, cluster_size)? else {
            return Ok(Located::Unallocated);
        };
        let l2_pos = l2_off + l2_index * l2_entry_size; // inside the table just checked, cannot overflow
        let l2 = self.entry(l2_pos, "L2 entry outside the source")?;
        // The second 64 bits of an extended entry: the subcluster allocation bitmap (§12¶6-8).
        let bitmap = if extended {
            self.entry(l2_pos + ENTRY_SIZE, "L2 entry outside the source")?
        } else {
            0
        };

        // `qemuspecs:qcow2@v11.1.4§11` (L2 entry): bit 62 selects the compressed descriptor, whose layout differs from the
        // standard one, so the standard descriptor's reserved bits do not apply to it. A compressed cluster has no
        // subclusters (§12¶2) and its bitmap field is reserved, set to 0.
        if l2 & L2_COMPRESSED != 0 {
            // `§1` (bit 2): with an external data file "neither compressed clusters nor internal snapshots are
            // supported".
            if self.header.has_external_data_file() {
                return Err(Error::Malformed(
                    "compressed cluster with an external data file",
                ));
            }
            if bitmap != 0 {
                return Err(Error::Malformed(
                    "compressed cluster with a nonzero subcluster bitmap",
                ));
            }
            return self.compressed(l2);
        }
        // Lines 578-597 (standard descriptor): bit 0 zero flag, bits 1-8 and 56-61 reserved and set to 0, bits 9-55
        // host cluster offset.
        if l2 & L2_RESERVED != 0 {
            return Err(Error::Malformed("reserved bits set in an L2 entry"));
        }
        let host = l2 & OFFSET_MASK;
        let zero_flag = l2 & L2_ZERO != 0;
        let external = h.has_external_data_file();
        // Lines 586-587: with version 2 or with extended L2 entries the zero flag is always 0.
        if zero_flag && (h.version < 3 || extended) {
            return Err(Error::Malformed(if extended {
                "zero flag set with extended L2 entries"
            } else {
                "zero flag set in a version 2 image"
            }));
        }
        // Lines 591-592: the host offset is aligned to a cluster boundary (a zero cluster may carry a preallocation).
        if host & (cluster_size - 1) != 0 {
            return Err(Error::Malformed("host cluster offset not cluster aligned"));
        }
        if extended {
            // §12¶8: a subcluster marked both allocated and reading as zeros breaks "the allocation status bit must
            // be unset".
            let (alloc, zero) = split_bitmap(bitmap);
            if alloc & zero != 0 {
                return Err(Error::Malformed(
                    "subcluster both allocated and reading as zeros",
                ));
            }
            // §12¶8: an allocated subcluster needs a valid host cluster offset; 0 is not one without an external
            // data file (`§11`: "The offset may only be 0 with bit 63 set ... when an external data file is used").
            if alloc != 0 && host == 0 && !external {
                return Err(Error::Malformed(
                    "allocated subcluster in a cluster with host offset 0",
                ));
            }
        }
        if external && !zero_flag {
            self.check_external_offset(guest_offset, l2, host, bitmap)?;
        }
        if zero_flag {
            // Lines 580-585: reads as zeros, host offset unused for reading, backing file not consulted.
            return Ok(Located::Standard {
                host,
                zero_flag,
                bitmap,
            });
        }
        if host == 0 && l2 & L2_COPIED != 0 && !external {
            // Lines 592-595: offset 0 with bit 63 set is only allowed with an external data file.
            return Err(Error::Malformed(
                "host offset 0 with the copied bit (external data file)",
            ));
        }
        // Offset 0 is guest cluster 0 only with the copied bit and an external data file (checked above).
        if host == 0 && !extended && !(external && l2 & L2_COPIED != 0) {
            return Ok(Located::Unallocated);
        }
        Ok(Located::Standard {
            host,
            zero_flag,
            bitmap,
        })
    }

    /// `qemuspecs:qcow2@v11.1.4§1` (bit 2): "The offset field in the Standard Cluster Descriptor must match the guest
    /// offset", the fixed host = guest mapping of `§11`. Called for a descriptor without the zero flag, whose offset is
    /// not read and so is not held to this.
    fn check_external_offset(
        &self,
        guest_offset: u64,
        l2: u64,
        host: u64,
        bitmap: u64,
    ) -> Result<(), Error> {
        let h = &self.header;
        let mapped = if h.has_extended_l2() {
            split_bitmap(bitmap).0 != 0
        } else {
            host != 0 || l2 & L2_COPIED != 0
        };
        if mapped && host != (guest_offset >> h.cluster_bits) << h.cluster_bits {
            return Err(Error::Malformed(
                "external data file offset differs from the guest offset",
            ));
        }
        Ok(())
    }

    /// Decode a compressed cluster descriptor (`qemuspecs:qcow2@v11.1.4§11`, "Compressed Clusters Descriptor").
    ///
    /// With `x = 62 - (cluster_bits - 8)`, bits 0 to x-1 are the host offset (bits above 55 must be 0) and bits x to 61
    /// the number of additional 512-byte sectors; the compressed data starts at the offset and spans at most to the end
    /// of the last of those sectors. Bit 63 is documented as 0 for compressed clusters; a set bit is not acted on.
    fn compressed(&self, l2: u64) -> Result<Located, Error> {
        let cb = self.header.cluster_bits;
        // Bounds the buffers a compressed read allocates to twice the cluster size, 4 MiB at most; the header parser
        // enforces the same cap, a header from `Image::from_parts` is not validated.
        if cb > COMPRESSED_MAX_CLUSTER_BITS {
            return Err(Error::TooLarge("cluster_bits above 21 (2 MB clusters)"));
        }
        let x = 62 - (cb - 8);
        let host = l2 & ((1u64 << x) - 1);
        // "If cluster_bits is small enough that this field includes bits beyond 55, those upper bits must be set to 0."
        if host >> 56 != 0 {
            return Err(Error::Malformed(
                "compressed cluster offset has bits above 55",
            ));
        }
        let extra_sectors = (l2 >> x) & ((1u64 << (62 - x)) - 1);
        let size = (extra_sectors + 1) * COMPRESSED_SECTOR - (host % COMPRESSED_SECTOR);
        self.checked_host(host)?;
        Ok(Located::Compressed { host, size })
    }

    /// Decompress the compressed cluster whose data is described by `host` and `size` into `out`, which is exactly one
    /// cluster. The bytes are decoded by the image's compression type (`qemuspecs:qcow2@v11.1.4§2`): 0 deflate
    /// without a zlib header, 1 zstd.
    fn decompress(&self, host: u64, size: u64, out: &mut [u8]) -> Result<(), Error> {
        // The data may run to the end of the file; a descriptor reaching past it is read as far as the file goes and
        // the decoder then finds a stream that is cut short.
        let avail = self.src.len().saturating_sub(host).min(size);
        let n = usize::try_from(avail).map_err(|_| Error::TooLarge("compressed cluster"))?;
        let mut data = vec![0u8; n];
        self.src.read_at(host, &mut data)?;
        match self.header.compression_type {
            0 => inflate::inflate(&data, out),
            1 => zstd::decompress(&data, out),
            _ => Err(Error::Unsupported("unknown compression_type")),
        }
    }

    /// Fill `buf` with the guest bytes at `guest_offset`; unallocated and zero clusters read as zeros here (the backing
    /// file is the caller's concern). A standard cluster cut short by the end of the source reads zeros past it.
    ///
    /// # Errors
    /// As [`Image::map_cluster`], plus the source's errors. A request that is not wholly inside the virtual size is
    /// [`Error::OutOfRange`].
    pub fn read_at(&self, guest_offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let size = self.header.size;
        let want = buf.len() as u64;
        let out = Error::OutOfRange {
            offset: guest_offset,
            len: want,
        };
        let end = guest_offset.checked_add(want).ok_or(out)?;
        if end > size {
            return Err(out);
        }
        if buf.is_empty() {
            return Ok(());
        }
        // The unit that is mapped independently: a subcluster with Extended L2 Entries, else the cluster.
        let unit = if self.header.has_extended_l2() {
            self.header.subcluster_size()
        } else {
            1u64 << self.header.cluster_bits.min(MAX_CLUSTER_BITS)
        };
        let cluster_size = unit;
        let mut pos = guest_offset;
        let mut done = 0usize;
        // The last compressed cluster decoded, so reads that stay inside it decode it once.
        let mut cached: Option<(u64, Vec<u8>)> = None;
        while done < buf.len() {
            let within = pos & (cluster_size - 1);
            let room = cluster_size - within;
            let left = (buf.len() - done) as u64;
            let n = usize::try_from(room.min(left)).map_err(|_| out)?;
            let chunk = &mut buf[done..done + n];
            match self.map_subcluster(pos)? {
                SubclusterKind::Unallocated | SubclusterKind::Zero => chunk.fill(0),
                SubclusterKind::Compressed { host_offset, size } => {
                    let cluster = pos >> self.header.cluster_bits;
                    if cached.as_ref().is_none_or(|(c, _)| *c != cluster) {
                        let len = usize::try_from(1u64 << self.header.cluster_bits)
                            .map_err(|_| Error::TooLarge("cluster size"))?;
                        let mut data = vec![0u8; len];
                        self.decompress(host_offset, size, &mut data)?;
                        cached = Some((cluster, data));
                    }
                    if let Some((_, data)) = &cached {
                        // The offset inside the cluster, which a subcluster-sized `within` does not give.
                        let at = usize::try_from(pos & ((1u64 << self.header.cluster_bits) - 1))
                            .map_err(|_| out)?;
                        chunk.copy_from_slice(&data[at..at + n]);
                    }
                }
                SubclusterKind::Standard { host_offset } => {
                    let from = host_offset
                        .checked_add(within)
                        .ok_or(Error::Malformed("host offset"))?;
                    // With an external data file the guest clusters are in the caller's second source.
                    let host_src: &dyn ByteSource = if self.header.has_external_data_file() {
                        match &self.data {
                            Some(d) => d,
                            None => return Err(Error::Unsupported(NEEDS_DATA_SOURCE)),
                        }
                    } else {
                        &self.src
                    };
                    let avail = host_src.len().saturating_sub(from);
                    let have = usize::try_from(avail).unwrap_or(usize::MAX).min(n);
                    let (head, tail) = chunk.split_at_mut(have);
                    if !head.is_empty() {
                        host_src.read_at(from, head)?;
                    }
                    tail.fill(0);
                }
            }
            done += n;
            pos += n as u64;
        }
        Ok(())
    }

    /// Read one 8-byte big-endian table entry (spec line 12) at `pos`.
    fn entry(&self, pos: u64, outside: &'static str) -> Result<u64, Error> {
        let mut b = [0u8; 8];
        match self.src.read_at(pos, &mut b) {
            Ok(()) => Ok(u64::from_be_bytes(b)),
            Err(Error::OutOfRange { .. }) => Err(Error::Malformed(outside)),
            Err(e) => Err(e),
        }
    }
}

/// Bytes per L1 or L2 entry (`sizeof(uint64_t)`, spec line 534).
const ENTRY_SIZE: u64 = 8;
/// Spec line 41: the smallest cluster is 512 bytes.
const MIN_CLUSTER_BITS: u32 = 9;
/// Keeps `1 << cluster_bits` and the products above it defined; far past the 2 MiB QEMU limit (spec line 43).
const MAX_CLUSTER_BITS: u32 = 31;
/// Bits 9-55 of an L1 entry (lines 550-552) and of a standard descriptor (line 591).
const OFFSET_MASK: u64 = ((1u64 << 56) - 1) & !((1u64 << 9) - 1);
/// L1 entry bits 0-8 and 56-62, reserved (lines 548, 555).
const L1_RESERVED: u64 = ((1u64 << 9) - 1) | (0x7f << 56);
/// L2 entry bit 62: compressed (line 565).
const L2_COMPRESSED: u64 = 1 << 62;
/// `qemuspecs:qcow2@v11.1.4§11`: compressed data is counted in 512-byte sectors.
const COMPRESSED_SECTOR: u64 = 512;
/// A compressed read allocates at most `2 << cluster_bits` bytes; this is the crate's 2 MB cluster cap.
const COMPRESSED_MAX_CLUSTER_BITS: u32 = 21;
/// L2 entry bit 63: refcount exactly one (line 568).
const L2_COPIED: u64 = 1 << 63;
/// Standard descriptor bit 0: reads as zeros (line 580).
const L2_ZERO: u64 = 1;
/// Standard descriptor bits 1-8 and 56-61, reserved (lines 589, 597).
const L2_RESERVED: u64 = (((1u64 << 9) - 1) & !1) | (0x3f << 56);

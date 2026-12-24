//! L1 and L2 lookup and reads (`qcow2.read`; `qemuspecs:qcow2@v11.1.4§11`; line numbers below are those of `qcow2.rst` at v11.1.4).

use crate::{ByteSource, Error, Header};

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
}

/// An opened image: the source and its validated header.
#[derive(Debug)]
pub struct Image<S: ByteSource> {
    src: S,
    header: Header,
}

impl<S: ByteSource> Image<S> {
    /// Wrap `src` with an already validated `header` (tests and callers that parsed it themselves).
    pub const fn from_parts(src: S, header: Header) -> Self {
        Self { src, header }
    }

    /// Parse the header of `src` and open it.
    ///
    /// # Errors
    /// Whatever [`Header::parse`] returns.
    pub fn open(src: S) -> Result<Self, Error> {
        let header = Header::parse(&src)?;
        Ok(Self { src, header })
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Look up the guest cluster containing `guest_offset`.
    ///
    /// # Errors
    /// [`Error::OutOfRange`] past the virtual size, [`Error::Malformed`] for a table entry that breaks the
    /// specification, [`Error::Unsupported`] for a compressed cluster.
    pub fn map_cluster(&self, guest_offset: u64) -> Result<ClusterKind, Error> {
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
        let cluster_size = 1u64 << h.cluster_bits;
        // Spec lines 534-540: l2_entries = cluster_size / sizeof(uint64_t); l2_index and l1_index follow.
        let l2_entries = cluster_size / ENTRY_SIZE;
        let cluster_index = guest_offset >> h.cluster_bits;
        let l2_index = cluster_index % l2_entries;
        let l1_index = cluster_index / l2_entries;
        // Spec lines 511-622 are silent on an l1_index at or past l1_size (the header says only that l1_size is the
        // number of entries, line 70); the spec gives no "unallocated" reading for it, so it is Malformed.
        if l1_index >= u64::from(h.l1_size) {
            return Err(Error::Malformed("L1 index past l1_size"));
        }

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
            return Ok(ClusterKind::Unallocated);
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

        let l2_pos = l2_off + l2_index * ENTRY_SIZE; // inside the table just checked, cannot overflow
        let l2 = self.entry(l2_pos, "L2 entry outside the source")?;

        // Spec lines 561-576 (L2 entry): bit 62 selects the compressed descriptor, which this release refuses
        // (ROADMAP D3). Its layout differs, so the standard descriptor's reserved bits do not apply to it.
        if l2 & L2_COMPRESSED != 0 {
            return Err(Error::Unsupported("compressed cluster"));
        }
        // Lines 578-597 (standard descriptor): bit 0 zero flag, bits 1-8 and 56-61 reserved and set to 0, bits 9-55
        // host cluster offset.
        if l2 & L2_RESERVED != 0 {
            return Err(Error::Malformed("reserved bits set in an L2 entry"));
        }
        let host = l2 & OFFSET_MASK;
        let zero = l2 & L2_ZERO != 0;
        // Lines 586-587: with version 2 the zero flag is always 0.
        if zero && h.version < 3 {
            return Err(Error::Malformed("zero flag set in a version 2 image"));
        }
        // Lines 591-592: the host offset is aligned to a cluster boundary (a zero cluster may carry a preallocation).
        if host & (cluster_size - 1) != 0 {
            return Err(Error::Malformed("host cluster offset not cluster aligned"));
        }
        if zero {
            // Lines 580-585: reads as zeros, host offset unused for reading, backing file not consulted.
            return Ok(ClusterKind::Zero);
        }
        if host == 0 {
            // Lines 592-595: offset 0 with bit 63 clear is unallocated; offset 0 with bit 63 set is only allowed with
            // an external data file, which this release refuses.
            return if l2 & L2_COPIED == 0 {
                Ok(ClusterKind::Unallocated)
            } else {
                Err(Error::Malformed(
                    "host offset 0 with the copied bit (external data file)",
                ))
            };
        }
        // A cluster may be cut short at the end of the file (a sparse tail); only its start must be inside.
        if host >= self.src.len() {
            return Err(Error::Malformed("host cluster outside the source"));
        }
        Ok(ClusterKind::Standard { host_offset: host })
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
        let cluster_size = 1u64 << self.header.cluster_bits.min(MAX_CLUSTER_BITS);
        let mut pos = guest_offset;
        let mut done = 0usize;
        while done < buf.len() {
            let within = pos & (cluster_size - 1);
            let room = cluster_size - within;
            let left = (buf.len() - done) as u64;
            let n = usize::try_from(room.min(left)).map_err(|_| out)?;
            let chunk = &mut buf[done..done + n];
            match self.map_cluster(pos)? {
                ClusterKind::Unallocated | ClusterKind::Zero => chunk.fill(0),
                ClusterKind::Standard { host_offset } => {
                    let from = host_offset
                        .checked_add(within)
                        .ok_or(Error::Malformed("host offset"))?;
                    let avail = self.src.len().saturating_sub(from);
                    let have = usize::try_from(avail).unwrap_or(usize::MAX).min(n);
                    let (head, tail) = chunk.split_at_mut(have);
                    if !head.is_empty() {
                        self.src.read_at(from, head)?;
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
/// L2 entry bit 63: refcount exactly one (line 568).
const L2_COPIED: u64 = 1 << 63;
/// Standard descriptor bit 0: reads as zeros (line 580).
const L2_ZERO: u64 = 1;
/// Standard descriptor bits 1-8 and 56-61, reserved (lines 589, 597).
const L2_RESERVED: u64 = (((1u64 << 9) - 1) & !1) | (0x3f << 56);

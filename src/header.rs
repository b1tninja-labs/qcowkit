//! The fixed header (`qcow2.read`; `qemuspecs:qcow2@v11.1.4§1`, `§2` and `§3`; line numbers below are those of `qcow2.rst` at v11.1.4, see `docs/sources.md`).

use crate::{ByteSource, Error};

/// The parsed fixed header of a version 2 or 3 image. Fields are the spec's, in host byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)] // each field is the spec field of the same name
pub struct Header {
    pub version: u32,
    pub backing_file_offset: u64,
    pub backing_file_size: u32,
    pub cluster_bits: u32,
    pub size: u64,
    pub crypt_method: u32,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    pub nb_snapshots: u32,
    pub snapshots_offset: u64,
    pub incompatible_features: u64,
    pub compatible_features: u64,
    pub autoclear_features: u64,
    pub refcount_order: u32,
    pub header_length: u32,
    /// 0 deflate, 1 zstd; 0 when the field is absent.
    pub compression_type: u8,
}

impl Header {
    /// The cluster size in bytes, `1 << cluster_bits`. Only meaningful for a header that [`Header::parse`] accepted.
    #[must_use]
    pub const fn cluster_size(&self) -> u64 {
        1 << self.cluster_bits
    }

    /// Whether the image uses Extended L2 Entries (incompatible feature bit 4, `qemuspecs:qcow2@v11.1.4§12`).
    #[must_use]
    pub const fn has_extended_l2(&self) -> bool {
        self.incompatible_features & INCOMPAT_EXTENDED_L2 != 0
    }

    /// Whether guest clusters are stored in an external data file (incompatible feature bit 2,
    /// `qemuspecs:qcow2@v11.1.4§1`). The image then needs a data source: [`Image::open_with_data_file`](crate::Image).
    #[must_use]
    pub const fn has_external_data_file(&self) -> bool {
        self.incompatible_features & INCOMPAT_EXTERNAL_DATA != 0
    }

    /// Whether the "raw external data" autoclear bit (bit 1, `qemuspecs:qcow2@v11.1.4§1`) is set: the data file reads
    /// as a standalone raw image. Reading still follows the L2 tables, as `qemu-img` does.
    #[must_use]
    pub const fn has_raw_external_data(&self) -> bool {
        self.autoclear_features & AUTOCLEAR_RAW_EXTERNAL != 0
    }

    /// The size in bytes of the unit that is allocated independently: one subcluster for an image with Extended L2
    /// Entries (the cluster size divided by the 32 subclusters of `qemuspecs:qcow2@v11.1.4§12¶2`), else the whole
    /// cluster. Only meaningful for a header that [`Header::parse`] accepted.
    #[must_use]
    pub const fn subcluster_size(&self) -> u64 {
        if self.has_extended_l2() {
            self.cluster_size() / SUBCLUSTERS_PER_CLUSTER
        } else {
            self.cluster_size()
        }
    }

    /// Parse and validate the header at offset 0 of `src`.
    ///
    /// Reads at most 105 bytes into fixed stack buffers; no value from the file sizes an allocation.
    ///
    /// # Errors
    /// [`Error::BadMagic`], [`Error::UnsupportedVersion`], [`Error::Malformed`] and [`Error::TooLarge`] for a field
    /// outside the specification or the crate's caps; [`Error::Unsupported`] for an unknown incompatible feature bit,
    /// a feature this release refuses (ROADMAP D3) or encryption; [`Error::OutOfRange`] when the source is
    /// shorter than the header.
    pub fn parse<S: ByteSource + ?Sized>(src: &S) -> Result<Self, Error> {
        // Lines 19-88 of the spec: the 72 bytes common to versions 2 and 3.
        let mut fixed = [0u8; V2_HEADER_LEN];
        src.read_at(0, &mut fixed)?;
        let magic = be32(&fixed, 0);
        if magic != MAGIC {
            return Err(Error::BadMagic);
        }
        let version = be32(&fixed, 4);
        if version != 2 && version != 3 {
            return Err(Error::UnsupportedVersion(version));
        }
        let mut h = Self {
            version,
            backing_file_offset: be64(&fixed, 8),
            backing_file_size: be32(&fixed, 16),
            cluster_bits: be32(&fixed, 20),
            size: be64(&fixed, 24),
            crypt_method: be32(&fixed, 32),
            l1_size: be32(&fixed, 36),
            l1_table_offset: be64(&fixed, 40),
            refcount_table_offset: be64(&fixed, 48),
            refcount_table_clusters: be32(&fixed, 56),
            nb_snapshots: be32(&fixed, 60),
            snapshots_offset: be64(&fixed, 64),
            // Lines 90-92 and 212-214: a version 2 header has none of the additional fields; lines 179-181 and 185-188
            // give its refcount_order as 4 and its header_length as 72, and the feature bitmasks are absent, so zero.
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: 72,
            compression_type: 0,
        };
        if version == 3 {
            // Lines 93-188: bytes 72..104 hold the three feature masks, refcount_order and header_length.
            let mut ext = [0u8; V3_HEADER_LEN as usize - V2_HEADER_LEN];
            src.read_at(V2_HEADER_LEN as u64, &mut ext)?;
            h.incompatible_features = be64(&ext, 0);
            h.compatible_features = be64(&ext, 8);
            h.autoclear_features = be64(&ext, 16);
            h.refcount_order = be32(&ext, 24);
            h.header_length = be32(&ext, 28);
            // Lines 184-188: at least 104 and a multiple of 8.
            if h.header_length < V3_HEADER_LEN {
                return Err(Error::Malformed("header_length below 104"));
            }
            if h.header_length % 8 != 0 {
                return Err(Error::Malformed("header_length not a multiple of 8"));
            }
            // Lines 212-214 and 218-235: compression_type sits at offset 104 and is absent when header_length is
            // less than or equal to that offset.
            if h.header_length > V3_HEADER_LEN {
                let mut ct = [0u8; 1];
                src.read_at(u64::from(V3_HEADER_LEN), &mut ct)?;
                h.compression_type = ct[0];
            }
        }
        h.validate()?;
        Ok(h)
    }

    /// The checks that need only the parsed fields.
    fn validate(&self) -> Result<(), Error> {
        // Lines 95-131 (incompatible feature bits): an unknown bit must fail the open (lines 96-97).
        let unknown = self.incompatible_features & !KNOWN_INCOMPATIBLE;
        if unknown != 0 {
            return Err(Error::Unsupported("unknown incompatible feature bit"));
        }
        // Bit 1, corrupt: any data structure may be corrupt (lines 104-108), so no read is trustworthy.
        if self.incompatible_features & INCOMPAT_CORRUPT != 0 {
            return Err(Error::Unsupported("corrupt bit set"));
        }
        // Bit 2 (`qemuspecs:qcow2@v11.1.4§1`): the guest clusters live in an external data file, which the caller
        // supplies (`Image::open_with_data_file`); `Image::open` refuses such an image by name. "neither compressed
        // clusters nor internal snapshots are supported" with it, so a snapshot table is malformed here. Bit 4
        // (extended L2 entries, `§12`) is read; see the cluster_bits check below.
        if self.has_external_data_file() && self.nb_snapshots != 0 {
            return Err(Error::Malformed(
                "internal snapshots with an external data file",
            ));
        }
        // Autoclear bit 1 (`§1`, "Raw external data bit") is informational for a reader: the text says it "may only be
        // set if the External Data File bit is also set" and "conflicts with backing files", constraints on a writer.
        // Autoclear bits never refuse an open, so neither is checked; reads follow the L2 tables either way.
        // Bit 3 (`qemuspecs:qcow2@v11.1.4§1`, `§2`): the compression_type field must be present and non-zero; 1 is zstd,
        // any other value is not defined.
        if self.incompatible_features & INCOMPAT_COMPRESSION_TYPE != 0 {
            match self.compression_type {
                0 => {
                    return Err(Error::Malformed(
                        "compression type bit set but compression_type is zero or absent",
                    ));
                }
                1 => {}
                _ => return Err(Error::Unsupported("unknown compression_type")),
            }
        }
        // `qemuspecs:qcow2@v11.1.4§1` (cluster_bits note): with Extended L2 Entries cluster_bits must be at least 14.
        if self.has_extended_l2() && self.cluster_bits < EXTENDED_L2_MIN_CLUSTER_BITS {
            return Err(Error::Malformed(
                "extended L2 entries need cluster_bits of at least 14",
            ));
        }
        // Lines 218-235 (notably 224-227): without the compression type bit the field must be absent or zero.
        if self.compression_type != 0 && self.incompatible_features & INCOMPAT_COMPRESSION_TYPE == 0
        {
            return Err(Error::Malformed(
                "compression_type nonzero without its incompatible bit",
            ));
        }
        // Lines 64-67: 0 is no encryption; 1 (AES) and 2 (LUKS) are refused. Values above 2 are not defined.
        match self.crypt_method {
            0 => {}
            1 | 2 => return Err(Error::Unsupported("encryption")),
            _ => return Err(Error::Malformed("crypt_method not 0, 1 or 2")),
        }
        // Lines 38-41: cluster_bits must not be less than 9.
        if self.cluster_bits < MIN_CLUSTER_BITS {
            return Err(Error::Malformed("cluster_bits below 9"));
        }
        // Lines 43-45: QEMU's implementation limit is a 2 MB cluster, which is the crate's cap. It also keeps
        // `1 << cluster_bits` and every cluster-sized buffer small.
        if self.cluster_bits > MAX_CLUSTER_BITS {
            return Err(Error::TooLarge("cluster_bits above 21 (2 MB clusters)"));
        }
        // Lines 33-36: backing_file_size must not exceed 1023, and is undefined when there is no backing file.
        if self.backing_file_offset != 0 && self.backing_file_size > MAX_BACKING_NAME {
            return Err(Error::Malformed("backing_file_size above 1023"));
        }
        // Lines 177-182: refcount_order may not exceed 6.
        if self.refcount_order > MAX_REFCOUNT_ORDER {
            return Err(Error::Malformed("refcount_order above 6"));
        }
        // Lines 72-74 and 76-78: both table offsets must be cluster aligned.
        let mask = self.cluster_size() - 1;
        if self.l1_table_offset & mask != 0 {
            return Err(Error::Malformed("l1_table_offset not cluster aligned"));
        }
        if self.refcount_table_offset & mask != 0 {
            return Err(Error::Malformed(
                "refcount_table_offset not cluster aligned",
            ));
        }
        // Lines 69-70 give no maximum for l1_size; lines 53-54 (the size note) say QEMU limits the L1 table to 32 MB.
        // Adopting that as the cap bounds the table to MAX_TABLE_BYTES whatever a later reader allocates or walks.
        if u64::from(self.l1_size) * 8 > MAX_TABLE_BYTES {
            return Err(Error::TooLarge("l1_size above 32 MB of L1 entries"));
        }
        // Lines 80-81 give no maximum for refcount_table_clusters; lines 474-479 give QEMU's limit of 8 MB for the
        // refcount table, which the crate adopts. The product fits u64: the factors are below 2^32 and 2^21.
        if u64::from(self.refcount_table_clusters) * self.cluster_size() > MAX_REFCOUNT_TABLE_BYTES
        {
            return Err(Error::TooLarge("refcount table above 8 MB"));
        }
        // A table that runs past 2^64 cannot be addressed in the file.
        if self
            .l1_table_offset
            .checked_add(u64::from(self.l1_size) * 8)
            .is_none()
        {
            return Err(Error::Malformed("L1 table runs past 2^64"));
        }
        if self
            .refcount_table_offset
            .checked_add(u64::from(self.refcount_table_clusters) * self.cluster_size())
            .is_none()
        {
            return Err(Error::Malformed("refcount table runs past 2^64"));
        }
        // `qemuspecs:qcow2@v11.1.4§13`: snapshots do not change how the image is read. The header's L1 table is the
        // active one, the guest's view; the snapshot table only lists the others (see `snapshots::list`). So an image
        // with snapshots opens, and only the table's place is checked here. `§1` (`snapshots_offset`): the table
        // "Must be aligned to a cluster boundary" (not consulted when there are no snapshots, as qemu leaves a stale
        // offset); `§1` gives no maximum for `nb_snapshots`, the crate adopts `snapshots::MAX_SNAPSHOTS`; every entry
        // is at least 40 bytes (`§13`), and the table must not run past 2^64.
        if self.nb_snapshots != 0 {
            if self.nb_snapshots > crate::snapshots::MAX_SNAPSHOTS {
                return Err(Error::TooLarge("nb_snapshots above 65536"));
            }
            if self.snapshots_offset & (self.cluster_size() - 1) != 0 {
                return Err(Error::Malformed("snapshots_offset not cluster aligned"));
            }
            if self
                .snapshots_offset
                .checked_add(u64::from(self.nb_snapshots) * 40)
                .is_none()
            {
                return Err(Error::Malformed("snapshot table runs past 2^64"));
            }
        }
        Ok(())
    }
}

/// Lines 19-20: the magic string `QFI\xfb`.
const MAGIC: u32 = u32::from_be_bytes([b'Q', b'F', b'I', 0xfb]);
/// Lines 90-91: a version 2 header is exactly 72 bytes.
const V2_HEADER_LEN: usize = 72;
/// Lines 91-93 and 184-188: a version 3 header is at least 104 bytes, through `header_length`.
const V3_HEADER_LEN: u32 = 104;
/// Lines 38-41.
const MIN_CLUSTER_BITS: u32 = 9;
/// Lines 43-45: 2 MB is `1 << 21`.
const MAX_CLUSTER_BITS: u32 = 21;
/// Lines 33-36.
const MAX_BACKING_NAME: u32 = 1023;
/// Lines 177-182.
const MAX_REFCOUNT_ORDER: u32 = 6;
/// Lines 53-54 (the size note): 32 MB, in bytes.
const MAX_TABLE_BYTES: u64 = 32 << 20;
/// Lines 474-479: QEMU's implementation limit on the refcount table, 8 MB, in bytes.
const MAX_REFCOUNT_TABLE_BYTES: u64 = 8 << 20;
/// Lines 104-108, bit 1.
const INCOMPAT_CORRUPT: u64 = 1 << 1;
/// Lines 109-120, bit 2.
const INCOMPAT_EXTERNAL_DATA: u64 = 1 << 2;
/// `qemuspecs:qcow2@v11.1.4§1`, autoclear bit 1: raw external data.
const AUTOCLEAR_RAW_EXTERNAL: u64 = 1 << 1;
/// Lines 121-125, bit 3.
const INCOMPAT_COMPRESSION_TYPE: u64 = 1 << 3;
/// Lines 126-130, bit 4.
const INCOMPAT_EXTENDED_L2: u64 = 1 << 4;
/// `qemuspecs:qcow2@v11.1.4§1`: the smallest `cluster_bits` of an image with Extended L2 Entries.
const EXTENDED_L2_MIN_CLUSTER_BITS: u32 = 14;
/// `qemuspecs:qcow2@v11.1.4§12¶2`: standard clusters are divided into 32 subclusters.
pub(crate) const SUBCLUSTERS_PER_CLUSTER: u64 = 32;
/// Bits 0 to 4 are defined; bits 5 to 63 are reserved (line 131). Bit 0 is the dirty bit, accepted for
/// reading because nothing here consults refcounts.
const KNOWN_INCOMPATIBLE: u64 = 0b1_1111;

fn be32(b: &[u8], at: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[at..at + 4]);
    u32::from_be_bytes(a)
}

fn be64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_be_bytes(a)
}

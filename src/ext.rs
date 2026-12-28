//! Header extensions and the backing file name (`qcow2.read`; `qemuspecs:qcow2@v11.1.4§4` and `§5`; line numbers below are those of `qcow2.rst` at v11.1.4).

use crate::{ByteSource, Error, Header};
use alloc::vec;
use alloc::vec::Vec;

/// Header extension type 0: end of the header extension area (spec line 255).
const EXT_END: u32 = 0x0000_0000;
/// Backing file format name string (spec line 256).
const EXT_BACKING_FORMAT: u32 = 0xe279_2aca;
/// Feature name table (spec line 257); skipped, optional (spec lines 294-316).
const EXT_FEATURE_TABLE: u32 = 0x6803_f857;
/// Bitmaps extension (spec line 258); skipped.
const EXT_BITMAPS: u32 = 0x2385_2875;
/// Full disk encryption header pointer (spec line 259); skipped.
const EXT_CRYPTO_HEADER: u32 = 0x0537_be77;
/// External data file name string (spec line 260).
const EXT_EXTERNAL_DATA_FILE: u32 = 0x4441_5441;

/// Fixed size of the type and length words that start each extension (spec lines 254-263).
const EXT_HEADER_LEN: u64 = 8;
/// Extensions are padded to a multiple of 8 (spec lines 265-266).
const EXT_ALIGN: u64 = 8;

/// The header length of a version 2 image, always assumed (spec lines 90 and 185-186).
const V2_HEADER_LEN: u64 = 72;
/// The least header length of a version 3 image (spec lines 91 and 187).
const V3_MIN_HEADER_LEN: u32 = 104;
/// Longest backing file name, in bytes (spec lines 18-19, 28-30: "must not be longer than 1023 bytes").
const MAX_BACKING_NAME: u32 = 1023;
/// The smallest `cluster_bits` (spec lines 34-36: "must not be less than 9").
const MIN_CLUSTER_BITS: u32 = 9;

/// Crate cap on a copied string extension (backing format name, external data file name), in bytes. The spec gives
/// no bound for these; the crate reuses the backing file name bound so a hostile length never sizes an allocation.
pub const MAX_STRING_EXTENSION: usize = MAX_BACKING_NAME as usize;

/// The header extensions this release reports; unknown types are skipped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extensions {
    /// The backing file format name (type 0xe2792aca), if present.
    pub backing_format: Option<Vec<u8>>,
    /// The external data file name (type 0x44415441), if present: the caller resolves it to the data source.
    pub external_data_file: Option<Vec<u8>>,
}

/// The bytes of the first cluster that are available: `min(cluster size, source length)`. Every offset and length in
/// this module is checked against it before a read or an allocation.
fn first_cluster_limit<S: ByteSource + ?Sized>(src: &S, header: &Header) -> Result<u64, Error> {
    // `1 << cluster_bits` would panic or wrap for a hostile shift, so the shift is bounded here (spec line 34-36 gives
    // the lower bound; 63 keeps the shift in a u64).
    if header.cluster_bits < MIN_CLUSTER_BITS || header.cluster_bits > 62 {
        return Err(Error::Malformed("cluster_bits"));
    }
    Ok((1u64 << header.cluster_bits).min(src.len()))
}

/// Where the extension area starts: right after the header (spec lines 249-251).
fn area_start(header: &Header) -> Result<u64, Error> {
    match header.version {
        2 => Ok(V2_HEADER_LEN),
        3 => {
            let len = header.header_length;
            if len < V3_MIN_HEADER_LEN || len % 8 != 0 {
                return Err(Error::Malformed("header_length"));
            }
            Ok(u64::from(len))
        }
        v => Err(Error::UnsupportedVersion(v)),
    }
}

/// Walk the extension area. `visit(type, data_offset, data_len)` is called for each extension except the terminator,
/// with `data_len` already checked to lie inside the first cluster. Returns the offset just past the area: past the
/// terminator's type and length words, or the end of the first cluster when there is no terminator.
fn walk<S, F>(src: &S, header: &Header, mut visit: F) -> Result<u64, Error>
where
    S: ByteSource + ?Sized,
    F: FnMut(u32, u64, u64) -> Result<(), Error>,
{
    let mut limit = first_cluster_limit(src, header)?;
    let mut pos = area_start(header)?;
    if pos > limit {
        return Err(Error::Malformed("header_length past the first cluster"));
    }
    // The backing file name sits after the extension area in the first cluster (spec lines 275-278), so a name that
    // follows the header directly, with no terminator, ends the area where the name begins. A name that lies inside
    // the area is refused by `backing_file_name`.
    if header.backing_file_offset >= pos && header.backing_file_offset < limit {
        limit = header.backing_file_offset;
    }
    let mut seen = 0u8;
    loop {
        let left = limit - pos;
        if left == 0 {
            // No terminator, but the first cluster ended: the area ends here.
            return Ok(limit);
        }
        if left < EXT_HEADER_LEN {
            return Err(Error::Malformed("truncated header extension"));
        }
        let mut words = [0u8; 8];
        src.read_at(pos, &mut words)?;
        let ty = u32::from_be_bytes([words[0], words[1], words[2], words[3]]);
        let len = u64::from(u32::from_be_bytes([words[4], words[5], words[6], words[7]]));
        pos += EXT_HEADER_LEN;
        if ty == EXT_END {
            return Ok(pos);
        }
        // Each type at most once (spec lines 268-269); only the types this module names are tracked.
        let bit = match ty {
            EXT_BACKING_FORMAT => 1,
            EXT_FEATURE_TABLE => 2,
            EXT_BITMAPS => 4,
            EXT_CRYPTO_HEADER => 8,
            EXT_EXTERNAL_DATA_FILE => 16,
            _ => 0,
        };
        if seen & bit != 0 {
            return Err(Error::Malformed("header extension appears twice"));
        }
        seen |= bit;
        // `len` is at most u32::MAX, so rounding up in u64 cannot overflow. The padded size must fit in what is left
        // of the first cluster; this runs before any slice or allocation.
        let padded = (len + (EXT_ALIGN - 1)) & !(EXT_ALIGN - 1);
        if padded > limit - pos {
            return Err(Error::Malformed(
                "header extension runs past the first cluster",
            ));
        }
        visit(ty, pos, len)?;
        pos += padded;
    }
}

/// Copy a string extension, after the cap (never an allocation sized by the file beyond the cap).
fn read_string<S: ByteSource + ?Sized>(
    src: &S,
    offset: u64,
    len: u64,
    what: &'static str,
) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(len).map_err(|_| Error::TooLarge(what))?;
    if len > MAX_STRING_EXTENSION {
        return Err(Error::TooLarge(what));
    }
    let mut buf = vec![0u8; len];
    src.read_at(offset, &mut buf)?;
    Ok(buf)
}

impl Extensions {
    /// Walk the extension area that follows the header, up to the terminator, bounded by the first cluster.
    ///
    /// Unknown extension types are skipped (spec line 262). A known type that appears twice is refused (spec lines
    /// 268-269). Each string is copied only after its length is checked against the rest of the first cluster and
    /// against [`MAX_STRING_EXTENSION`].
    ///
    /// # Errors
    /// [`Error::Malformed`] for a length that runs past the first cluster, a repeated type or a truncated extension
    /// header, [`Error::TooLarge`] for a string above the cap, [`Error::OutOfRange`] from the source.
    pub fn parse<S: ByteSource + ?Sized>(src: &S, header: &Header) -> Result<Self, Error> {
        let mut out = Self::default();
        walk(src, header, |ty, off, len| {
            match ty {
                EXT_BACKING_FORMAT => {
                    out.backing_format = Some(read_string(src, off, len, "backing format name")?);
                }
                EXT_EXTERNAL_DATA_FILE => {
                    out.external_data_file =
                        Some(read_string(src, off, len, "external data file name")?);
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(out)
    }
}

/// The external data file name (header extension 0x44415441, `qemuspecs:qcow2@v11.1.4§4` and `§5`), as bytes: never
/// opened by the core, the caller resolves it (relative to the image, as qemu does) and passes the file to
/// [`Image::open_with_data_file`](crate::Image::open_with_data_file). `None` when the extension is absent.
///
/// # Errors
/// As [`Extensions::parse`].
pub fn external_data_file_name<S: ByteSource + ?Sized>(
    src: &S,
    header: &Header,
) -> Result<Option<Vec<u8>>, Error> {
    Ok(Extensions::parse(src, header)?.external_data_file)
}

/// The backing file name: stored as bytes, not null terminated, never opened by the core. `None` when the image has no
/// backing file.
///
/// The name must lie in the first cluster after the end of the header extension area (spec lines 275-280); this walks
/// the extensions to find that end.
///
/// # Errors
/// [`Error::Malformed`] when the name is longer than 1023 bytes, lies outside the first cluster or overlaps the header
/// and extension area.
pub fn backing_file_name<S: ByteSource + ?Sized>(
    src: &S,
    header: &Header,
) -> Result<Option<Vec<u8>>, Error> {
    if header.backing_file_offset == 0 {
        return Ok(None);
    }
    if header.backing_file_size > MAX_BACKING_NAME {
        return Err(Error::Malformed("backing_file_size"));
    }
    let limit = first_cluster_limit(src, header)?;
    let area_end = walk(src, header, |_, _, _| Ok(()))?;
    let off = header.backing_file_offset;
    let len = u64::from(header.backing_file_size);
    let end = off
        .checked_add(len)
        .ok_or(Error::Malformed("backing file name past the first cluster"))?;
    if end > limit {
        return Err(Error::Malformed("backing file name past the first cluster"));
    }
    if off < area_end {
        return Err(Error::Malformed(
            "backing file name overlaps the header extensions",
        ));
    }
    let mut buf = vec![0u8; header.backing_file_size as usize];
    src.read_at(off, &mut buf)?;
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first 536 bytes of `overlay.qcow2` as built by `tests/oracle/make.sh` (qemu-img 11.1.4); the rest of the
    /// first cluster is zero.
    const OVERLAY_HEAD: [u8; 536] = [
        0x51, 0x46, 0x49, 0xfb, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x10, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x70, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe2, 0x79, 0x2a, 0xca, 0x00, 0x00, 0x00, 0x05,
        0x71, 0x63, 0x6f, 0x77, 0x32, 0x00, 0x00, 0x00, 0x68, 0x03, 0xf8, 0x57, 0x00, 0x00, 0x01,
        0x80, 0x00, 0x00, 0x64, 0x69, 0x72, 0x74, 0x79, 0x20, 0x62, 0x69, 0x74, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x63, 0x6f, 0x72, 0x72, 0x75, 0x70, 0x74, 0x20, 0x62,
        0x69, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x65, 0x78, 0x74, 0x65, 0x72, 0x6e,
        0x61, 0x6c, 0x20, 0x64, 0x61, 0x74, 0x61, 0x20, 0x66, 0x69, 0x6c, 0x65, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x63, 0x6f, 0x6d,
        0x70, 0x72, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x20, 0x74, 0x79, 0x70, 0x65, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x65, 0x78, 0x74, 0x65, 0x6e, 0x64, 0x65, 0x64, 0x20, 0x4c, 0x32, 0x20, 0x65, 0x6e, 0x74,
        0x72, 0x69, 0x65, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x72, 0x65, 0x66, 0x63, 0x6f, 0x75, 0x6e,
        0x74, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x62, 0x69, 0x74, 0x6d, 0x61, 0x70, 0x73, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x72, 0x61, 0x77, 0x20, 0x65, 0x78,
        0x74, 0x65, 0x72, 0x6e, 0x61, 0x6c, 0x20, 0x64, 0x61, 0x74, 0x61, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x76, 0x33, 0x2e, 0x71, 0x63, 0x6f, 0x77, 0x32,
    ];

    fn hdr(version: u32, header_length: u32, cluster_bits: u32) -> Header {
        Header {
            version,
            backing_file_offset: 0,
            backing_file_size: 0,
            cluster_bits,
            size: 0,
            crypt_method: 0,
            l1_size: 0,
            l1_table_offset: 0,
            refcount_table_offset: 0,
            refcount_table_clusters: 0,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length,
            compression_type: 0,
        }
    }

    /// A version 3 header with 512 byte clusters and the 112 byte header most images carry.
    fn h512() -> Header {
        hdr(3, 112, 9)
    }

    fn ext(ty: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&ty.to_be_bytes());
        v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        v.extend_from_slice(data);
        while v.len() % 8 != 0 {
            v.push(0);
        }
        v
    }

    /// One 512 byte cluster: 112 header bytes (zero) then `body`, zero filled.
    fn image(body: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; 112];
        v.extend_from_slice(body);
        assert!(v.len() <= 512);
        v.resize(512, 0);
        v
    }

    fn overlay() -> (Vec<u8>, Header) {
        let mut data = OVERLAY_HEAD.to_vec();
        data.resize(65536, 0);
        let mut h = hdr(3, 112, 16);
        h.backing_file_offset = 0x210;
        h.backing_file_size = 8;
        (data, h)
    }

    #[test]
    fn a_backing_name_right_after_the_header_without_a_terminator_is_read() {
        // The name directly follows the header: no extension, no terminator (images from before extensions existed).
        for (version, at) in [(2u32, 72usize), (3, 112)] {
            let mut data = vec![0u8; 512];
            data[at..at + 8].copy_from_slice(b"base.img");
            let mut h = hdr(version, if version == 2 { 72 } else { 112 }, 9);
            h.backing_file_offset = at as u64;
            h.backing_file_size = 8;
            assert_eq!(
                backing_file_name(&data[..], &h).unwrap().as_deref(),
                Some(&b"base.img"[..]),
                "v{version}"
            );
            assert_eq!(Extensions::parse(&data[..], &h), Ok(Extensions::default()));
        }
    }

    #[test]
    fn a_name_that_starts_inside_an_extension_is_still_refused() {
        let body = ext(EXT_BACKING_FORMAT, b"qcow2");
        let mut data = image(&body);
        let mut h = h512();
        h.backing_file_offset = 112 + 4; // inside the extension header
        h.backing_file_size = 4;
        data[116..120].copy_from_slice(b"abcd");
        assert!(backing_file_name(&data[..], &h).is_err());
    }

    #[test]
    fn no_extensions() {
        let data = image(&[]);
        assert_eq!(
            Extensions::parse(&data[..], &h512()),
            Ok(Extensions::default())
        );
    }

    #[test]
    fn v2_starts_at_72() {
        let mut data = vec![0u8; 512];
        data[72..88].copy_from_slice(&ext(EXT_BACKING_FORMAT, b"raw"));
        let h = hdr(2, 72, 9);
        let e = Extensions::parse(&data[..], &h).unwrap();
        assert_eq!(e.backing_format.as_deref(), Some(&b"raw"[..]));
        // The stored header_length of a v2 header is ignored: always 72.
        let h = hdr(2, 0, 9);
        assert_eq!(Extensions::parse(&data[..], &h).unwrap(), e);
    }

    #[test]
    fn backing_format_extension() {
        let mut body = ext(EXT_BACKING_FORMAT, b"qcow2");
        body.extend_from_slice(&ext(EXT_END, &[]));
        let e = Extensions::parse(&image(&body)[..], &h512()).unwrap();
        assert_eq!(e.backing_format.as_deref(), Some(&b"qcow2"[..]));
        assert_eq!(e.external_data_file, None);
    }

    #[test]
    fn external_data_file_extension() {
        let body = ext(EXT_EXTERNAL_DATA_FILE, b"data.raw");
        let e = Extensions::parse(&image(&body)[..], &h512()).unwrap();
        assert_eq!(e.external_data_file.as_deref(), Some(&b"data.raw"[..]));
        assert_eq!(e.backing_format, None);
    }

    #[test]
    fn unknown_type_is_skipped() {
        let mut body = ext(0x1234_5678, &[9u8; 13]);
        body.extend_from_slice(&ext(EXT_BACKING_FORMAT, b"vmdk"));
        let e = Extensions::parse(&image(&body)[..], &h512()).unwrap();
        assert_eq!(e.backing_format.as_deref(), Some(&b"vmdk"[..]));
    }

    #[test]
    fn known_skipped_types_are_skipped() {
        let mut body = ext(EXT_FEATURE_TABLE, &[1u8; 24]);
        body.extend_from_slice(&ext(EXT_BITMAPS, &[2u8; 24]));
        body.extend_from_slice(&ext(EXT_CRYPTO_HEADER, &[3u8; 16]));
        body.extend_from_slice(&ext(EXT_EXTERNAL_DATA_FILE, b"d"));
        let e = Extensions::parse(&image(&body)[..], &h512()).unwrap();
        assert_eq!(e.external_data_file.as_deref(), Some(&b"d"[..]));
    }

    #[test]
    fn duplicate_known_type_is_malformed() {
        for ty in [
            EXT_BACKING_FORMAT,
            EXT_EXTERNAL_DATA_FILE,
            EXT_FEATURE_TABLE,
            EXT_BITMAPS,
            EXT_CRYPTO_HEADER,
        ] {
            let mut body = ext(ty, b"ab");
            body.extend_from_slice(&ext(ty, b"cd"));
            assert!(matches!(
                Extensions::parse(&image(&body)[..], &h512()),
                Err(Error::Malformed(_))
            ));
        }
    }

    #[test]
    fn duplicate_unknown_type_is_allowed() {
        let mut body = ext(0x7777_7777, b"ab");
        body.extend_from_slice(&ext(0x7777_7777, b"cd"));
        assert!(Extensions::parse(&image(&body)[..], &h512()).is_ok());
    }

    #[test]
    fn length_past_the_cluster_is_malformed() {
        // 400 bytes of data starting at 120 end at 520 > 512.
        let mut body = vec![0u8; 8];
        body[..4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        body[4..].copy_from_slice(&400u32.to_be_bytes());
        assert!(matches!(
            Extensions::parse(&image(&body)[..], &h512()),
            Err(Error::Malformed(_))
        ));
        // Exactly to the end of the cluster is fine: 112 + 8 + 392 = 512.
        body[4..].copy_from_slice(&392u32.to_be_bytes());
        assert!(Extensions::parse(&image(&body)[..], &h512()).is_ok());
        // One byte more rounds to 400 and does not fit.
        body[4..].copy_from_slice(&393u32.to_be_bytes());
        assert!(matches!(
            Extensions::parse(&image(&body)[..], &h512()),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn length_that_overflows_u32_arithmetic() {
        for len in [u32::MAX, u32::MAX - 6, u32::MAX - 7, 0x8000_0000] {
            for ty in [0x1234_5678, EXT_BACKING_FORMAT, EXT_EXTERNAL_DATA_FILE] {
                let mut body = vec![0u8; 8];
                body[..4].copy_from_slice(&u32::to_be_bytes(ty));
                body[4..].copy_from_slice(&len.to_be_bytes());
                assert!(matches!(
                    Extensions::parse(&image(&body)[..], &h512()),
                    Err(Error::Malformed(_))
                ));
            }
        }
    }

    #[test]
    fn no_terminator_before_the_end_of_the_cluster() {
        // Fill the rest of the cluster with unknown extensions: 400 bytes = 8 + 392.
        let body = ext(0x1234_5678, &[0xaa; 392]);
        assert_eq!(body.len(), 400);
        let e = Extensions::parse(&image(&body)[..], &h512()).unwrap();
        assert_eq!(e, Extensions::default());
        // A tail shorter than a type and length word is a truncated extension: the source ends 4 bytes after the
        // extension at 496..504.
        let mut data = image(&[]);
        data[496..504].copy_from_slice(&ext(0x1234_5678, &[]));
        assert!(Extensions::parse(&data[..], &hdr(3, 496, 9)).is_ok());
        assert!(matches!(
            Extensions::parse(&data[..508], &hdr(3, 496, 9)),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn padding_is_skipped_and_may_be_nonzero() {
        // Length 5 is padded by 3 bytes; the next extension starts after them whatever they hold.
        let mut body = ext(EXT_BACKING_FORMAT, b"qcow2");
        body[13..16].copy_from_slice(&[0xff, 0xee, 0xdd]);
        body.extend_from_slice(&ext(EXT_EXTERNAL_DATA_FILE, b"x"));
        let e = Extensions::parse(&image(&body)[..], &h512()).unwrap();
        assert_eq!(e.backing_format.as_deref(), Some(&b"qcow2"[..]));
        assert_eq!(e.external_data_file.as_deref(), Some(&b"x"[..]));
        // The padding must lie inside the cluster too: 1 byte of data at 504 needs 8 + 8 bytes, 8 remain.
        let mut data = image(&[]);
        data[504..512].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1]);
        assert!(matches!(
            Extensions::parse(&data[..], &hdr(3, 504, 9)),
            Err(Error::Malformed(_))
        ));
        // 8 bytes of data at 496 end exactly at 512 and need no padding.
        let mut data = image(&[]);
        data[496..512].copy_from_slice(&ext(0x1234_5678, &[1u8; 8]));
        assert!(Extensions::parse(&data[..], &hdr(3, 496, 9)).is_ok());
    }

    #[test]
    fn string_cap() {
        let big = vec![b'a'; MAX_STRING_EXTENSION];
        let mut data = vec![0u8; 4096];
        data[112..112 + 8 + 1024].copy_from_slice(&ext(EXT_BACKING_FORMAT, &big));
        let h = hdr(3, 112, 12);
        let e = Extensions::parse(&data[..], &h).unwrap();
        assert_eq!(e.backing_format.as_deref(), Some(&big[..]));
        for ty in [EXT_BACKING_FORMAT, EXT_EXTERNAL_DATA_FILE] {
            let big = vec![b'a'; MAX_STRING_EXTENSION + 1];
            let mut data = vec![0u8; 4096];
            let x = ext(ty, &big);
            data[112..112 + x.len()].copy_from_slice(&x);
            assert!(matches!(
                Extensions::parse(&data[..], &h),
                Err(Error::TooLarge(_))
            ));
        }
        // An unknown type of the same size is skipped, not capped.
        let mut data = vec![0u8; 4096];
        let x = ext(0x1234_5678, &vec![b'a'; 3000]);
        data[112..112 + x.len()].copy_from_slice(&x);
        assert!(Extensions::parse(&data[..], &h).is_ok());
    }

    #[test]
    fn header_length_checks() {
        let data = image(&[]);
        for hl in [0, 72, 103, 108, 113] {
            assert!(matches!(
                Extensions::parse(&data[..], &hdr(3, hl, 9)),
                Err(Error::Malformed(_))
            ));
        }
        assert!(matches!(
            Extensions::parse(&data[..], &hdr(3, 520, 9)),
            Err(Error::Malformed(_))
        ));
        assert_eq!(
            Extensions::parse(&data[..], &hdr(1, 112, 9)),
            Err(Error::UnsupportedVersion(1))
        );
    }

    #[test]
    fn cluster_bits_bounds() {
        let data = image(&[]);
        for bits in [0, 8, 63, 64, 200, u32::MAX] {
            assert!(matches!(
                Extensions::parse(&data[..], &hdr(3, 112, bits)),
                Err(Error::Malformed(_))
            ));
        }
        // A cluster larger than the source is bounded by the source.
        assert!(Extensions::parse(&data[..], &hdr(3, 112, 40)).is_ok());
    }

    fn with_backing(off: u64, size: u32) -> Header {
        let mut h = h512();
        h.backing_file_offset = off;
        h.backing_file_size = size;
        h
    }

    /// An image whose extension area ends (after the terminator) at 128 and with a 600 byte cluster of room.
    fn backing_image(cluster_bits: u32) -> (Vec<u8>, Header) {
        let mut body = ext(EXT_BACKING_FORMAT, b"qcow2"); // 112..128
        body.extend_from_slice(&ext(EXT_END, &[])); // 128..136
        let mut data = vec![0u8; 1usize << cluster_bits];
        data[112..112 + body.len()].copy_from_slice(&body);
        for (i, b) in data.iter_mut().enumerate().skip(136) {
            *b = b'a' + u8::try_from(i % 26).unwrap();
        }
        (data, hdr(3, 112, cluster_bits))
    }

    #[test]
    fn no_backing_file() {
        let data = image(&[]);
        // Size is undefined without a backing file, so it is ignored when the offset is 0.
        let mut h = with_backing(0, 5000);
        assert_eq!(backing_file_name(&data[..], &h), Ok(None));
        h.backing_file_size = 3;
        assert_eq!(backing_file_name(&data[..], &h), Ok(None));
    }

    #[test]
    fn backing_name_limits() {
        let (data, h) = backing_image(12);
        let want = |off: usize, n: usize| Some(data[off..off + n].to_vec());
        let mut h0 = h.clone();
        h0.backing_file_offset = 136;
        for n in [0u32, 1, 1023] {
            h0.backing_file_size = n;
            assert_eq!(backing_file_name(&data[..], &h0), Ok(want(136, n as usize)));
        }
        for n in [1024u32, 4096, u32::MAX] {
            h0.backing_file_size = n;
            assert!(matches!(
                backing_file_name(&data[..], &h0),
                Err(Error::Malformed(_))
            ));
        }
    }

    #[test]
    fn backing_name_must_stay_inside_the_first_cluster() {
        let (data, h) = backing_image(12); // cluster 4096
        let mut h = h;
        h.backing_file_offset = 4096 - 10;
        h.backing_file_size = 10;
        assert!(backing_file_name(&data[..], &h).is_ok());
        h.backing_file_size = 11;
        assert!(matches!(
            backing_file_name(&data[..], &h),
            Err(Error::Malformed(_))
        ));
        h.backing_file_offset = 4096;
        h.backing_file_size = 1;
        assert!(matches!(
            backing_file_name(&data[..], &h),
            Err(Error::Malformed(_))
        ));
        h.backing_file_offset = u64::MAX;
        h.backing_file_size = 1023;
        assert!(matches!(
            backing_file_name(&data[..], &h),
            Err(Error::Malformed(_))
        ));
        h.backing_file_offset = u64::MAX - 5;
        h.backing_file_size = 10;
        assert!(matches!(
            backing_file_name(&data[..], &h),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn backing_name_must_not_overlap_the_header_or_extensions() {
        let (data, h) = backing_image(12);
        let mut h = h;
        h.backing_file_size = 4;
        for off in [1u64, 71, 72, 111, 120, 127, 135] {
            h.backing_file_offset = off;
            assert!(
                matches!(backing_file_name(&data[..], &h), Err(Error::Malformed(_))),
                "offset {off}"
            );
        }
        h.backing_file_offset = 136;
        assert!(backing_file_name(&data[..], &h).is_ok());
        // A name ending exactly where the extensions begin still overlaps nothing only if it starts after them.
        h.backing_file_offset = 108;
        assert!(backing_file_name(&data[..], &h).is_err());
    }

    #[test]
    fn backing_name_without_terminator_has_no_room() {
        // Extensions fill the cluster to its end: nothing is left for a name.
        let body = ext(0x1234_5678, &[0u8; 392]);
        let data = image(&body);
        let h = with_backing(500, 4);
        assert!(matches!(
            backing_file_name(&data[..], &h),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn backing_name_with_hostile_extensions_is_an_error() {
        let mut body = vec![0u8; 8];
        body[..4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        body[4..].copy_from_slice(&u32::MAX.to_be_bytes());
        let data = image(&body);
        assert!(matches!(
            backing_file_name(&data[..], &with_backing(300, 4)),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn real_overlay_fixture() {
        let (data, h) = overlay();
        let e = Extensions::parse(&data[..], &h).unwrap();
        // overlay.info.json: "backing-filename-format": "qcow2", "backing-filename": "v3.qcow2".
        assert_eq!(e.backing_format.as_deref(), Some(&b"qcow2"[..]));
        assert_eq!(e.external_data_file, None);
        assert_eq!(
            backing_file_name(&data[..], &h).unwrap().as_deref(),
            Some(&b"v3.qcow2"[..])
        );
        // A name that starts inside an extension (here inside the 384 byte feature table) is refused.
        let mut moved = h.clone();
        moved.backing_file_offset = 0x1f0;
        assert!(backing_file_name(&data[..], &moved).is_err());
    }

    #[test]
    fn real_overlay_matches_the_recorded_json() {
        let json = include_str!("../tests/oracle/recorded/overlay.info.json");
        assert!(json.contains("\"backing-filename-format\": \"qcow2\""));
        assert!(json.contains("\"backing-filename\": \"v3.qcow2\""));
    }

    #[test]
    fn real_image_without_backing_file() {
        let data: &[u8] = include_bytes!("../tests/oracle/recorded/v3-4k.qcow2");
        let h = hdr(3, 112, 12);
        let e = Extensions::parse(data, &h).unwrap();
        assert_eq!(e.external_data_file, None);
        assert_eq!(e.backing_format, None);
        assert_eq!(backing_file_name(data, &h), Ok(None));
    }

    #[test]
    fn truncation_and_bit_flip_sweeps_do_not_panic() {
        let (data, h) = overlay();
        // Every truncation of the head, with the header unchanged.
        for n in 0..=OVERLAY_HEAD.len() + 8 {
            let cut = &data[..n];
            let _ = Extensions::parse(cut, &h);
            let _ = backing_file_name(cut, &h);
        }
        // Every single-bit flip of the head.
        for byte in 0..OVERLAY_HEAD.len() {
            for bit in 0..8 {
                let mut d = data.clone();
                d[byte] ^= 1 << bit;
                let _ = Extensions::parse(&d[..], &h);
                let _ = backing_file_name(&d[..], &h);
            }
        }
        // Every single-bit flip of the header fields this module reads.
        for bit in 0..64 {
            let mut x = h.clone();
            x.backing_file_offset ^= 1 << bit;
            let _ = backing_file_name(&data[..], &x);
        }
        for bit in 0..32 {
            for f in 0..3 {
                let mut x = h.clone();
                match f {
                    0 => x.backing_file_size ^= 1 << bit,
                    1 => x.cluster_bits ^= 1 << bit,
                    _ => x.header_length ^= 1 << bit,
                }
                let _ = backing_file_name(&data[..], &x);
                let _ = Extensions::parse(&data[..], &x);
            }
            let mut x = h.clone();
            x.version ^= 1 << bit;
            let _ = Extensions::parse(&data[..], &x);
        }
    }
}

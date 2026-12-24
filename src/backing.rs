//! The first cluster of an image with a backing file (`qcow2.write`; `qemuspecs:qcow2@v11.1.4§1` for the header fields and `§4`/`§5` for the extensions; line numbers below are those of `qcow2.rst` at v11.1.4, mapped to sections in `docs/sources.md`):
//! the header, the header extensions and the backing file name that follows them.

use crate::encode::header_v3;
use crate::ext::MAX_STRING_EXTENSION;
use crate::{Error, Header};
use alloc::vec;
use alloc::vec::Vec;

/// Backing file format name string extension type (spec line 256 of `qcow2.rst`; same value as `ext.rs`).
const EXT_BACKING_FORMAT: u32 = 0xe279_2aca;
/// End of the header extension area (spec line 255): type 0 followed by a length word of 0.
const EXT_END: u32 = 0x0000_0000;
/// Each extension starts with a type word and a length word (spec lines 254-263).
const EXT_HEADER_LEN: usize = 8;
/// Extension data is padded up to a multiple of 8 (spec lines 265-266).
const EXT_ALIGN: usize = 8;
/// Longest backing file name (spec lines 33-36).
const MAX_BACKING_NAME: usize = 1023;
/// The version 3 header written by `header_v3`; the extension area follows it directly (spec lines 249-251).
const HEADER_LEN: usize = 104;
/// Cluster size range this crate accepts (spec lines 38-45; ROADMAP caps at 2 MB clusters).
const CLUSTER_BITS: core::ops::RangeInclusive<u32> = 9..=21;

/// A backing file to record. The core never opens it: the name is stored as bytes, not null terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backing<'a> {
    /// The backing file name (at most 1023 bytes).
    pub name: &'a [u8],
    /// The backing file format name for the 0xe2792aca extension, if known (for example `qcow2` or `raw`).
    pub format: Option<&'a [u8]>,
}

/// The whole first cluster (`1 << h.cluster_bits` bytes, zero padded) for header `h`: the 104 byte version 3 header,
/// then, when `backing` is given, a backing format extension (if `format` is set), the terminator extension, and the
/// backing file name directly after the extension area. `h.backing_file_offset` and `h.backing_file_size` are
/// overwritten with where the name went; without `backing` they are written as 0.
///
/// # Errors
/// [`Error::Malformed`] when the name is empty or longer than 1023 bytes or everything does not fit in the first
/// cluster; [`Error::TooLarge`] for a format name over 1023 bytes; [`Error::Malformed`] for `cluster_bits` outside 9..=21.
pub fn first_cluster(h: &Header, backing: Option<&Backing<'_>>) -> Result<Vec<u8>, Error> {
    if !CLUSTER_BITS.contains(&h.cluster_bits) {
        return Err(Error::Malformed("cluster_bits outside 9 to 21"));
    }
    if let Some(b) = backing {
        if b.name.is_empty() {
            return Err(Error::Malformed("backing file name is empty"));
        }
        if b.name.len() > MAX_BACKING_NAME {
            return Err(Error::Malformed("backing file name above 1023 bytes"));
        }
        if b.format.is_some_and(|f| f.len() > MAX_STRING_EXTENSION) {
            return Err(Error::TooLarge("backing format name above 1023 bytes"));
        }
    }
    let format = backing.and_then(|b| b.format);
    // Extension area: the optional format extension, then the terminator. Lines 249-291: the terminator is type 0;
    // its length word is 0. The terminator is written even without a backing file: a reader needs no extension area
    // then, but qemu writes one and `ext::Extensions::parse` accepts it, so the output is the same shape either way.
    let fmt_len = format.map_or(0, <[u8]>::len);
    let fmt_ext = match format {
        Some(_) => EXT_HEADER_LEN + fmt_len.next_multiple_of(EXT_ALIGN),
        None => 0,
    };
    let area_end = HEADER_LEN + fmt_ext + EXT_HEADER_LEN;
    let name_len = backing.map_or(0, |b| b.name.len());
    // Both operands are small (at most 104 + 8 + 1024 + 8 + 1023), so this cannot overflow.
    if area_end + name_len > 1usize << h.cluster_bits {
        return Err(Error::Malformed(
            "header, extensions and backing name exceed the first cluster",
        ));
    }
    // Lengths are bounded above (name and format at most 1023), so these conversions cannot fail.
    let name_len32 =
        u32::try_from(name_len).map_err(|_| Error::Malformed("backing file name length"))?;
    let fmt_len32 =
        u32::try_from(fmt_len).map_err(|_| Error::Malformed("backing format length"))?;
    let mut hh = h.clone();
    if backing.is_some() {
        // Lines 25-37: the name goes directly after the extension area, not null terminated.
        hh.backing_file_offset = area_end as u64;
        hh.backing_file_size = name_len32;
    } else {
        hh.backing_file_offset = 0;
        hh.backing_file_size = 0;
    }
    let mut out = vec![0u8; 1usize << h.cluster_bits];
    out[..HEADER_LEN].copy_from_slice(&header_v3(&hh));
    let mut at = HEADER_LEN;
    if let Some(f) = format {
        out[at..at + 4].copy_from_slice(&EXT_BACKING_FORMAT.to_be_bytes());
        out[at + 4..at + 8].copy_from_slice(&fmt_len32.to_be_bytes());
        out[at + 8..at + 8 + fmt_len].copy_from_slice(f);
        at += fmt_ext; // padding bytes stay zero
    }
    out[at..at + 4].copy_from_slice(&EXT_END.to_be_bytes());
    // bytes at+4..at+8 (length 0) are already zero
    if let Some(b) = backing {
        out[area_end..area_end + name_len].copy_from_slice(b.name);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::{Extensions, backing_file_name};

    fn hdr(bits: u32) -> Header {
        Header {
            version: 3,
            backing_file_offset: 0x77,
            backing_file_size: 9,
            cluster_bits: bits,
            size: 1 << 20,
            crypt_method: 0,
            l1_size: 1,
            l1_table_offset: 3u64.wrapping_shl(bits),
            refcount_table_offset: 1u64.wrapping_shl(bits),
            refcount_table_clusters: 1,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: 104,
            compression_type: 0,
        }
    }

    /// Parse `out` through the real readers; the source is padded to two clusters.
    fn read_back(out: &[u8]) -> (Header, Extensions, Option<Vec<u8>>) {
        let mut src = out.to_vec();
        src.resize(out.len() * 2, 0);
        let p = Header::parse(&src[..]).unwrap();
        let e = Extensions::parse(&src[..], &p).unwrap();
        let n = backing_file_name(&src[..], &p).unwrap();
        (p, e, n)
    }

    #[test]
    fn round_trips_through_the_reader() {
        for len in [1usize, 2, 7, 8, 9, 1023] {
            let name = vec![b'a'; len];
            for format in [
                None,
                Some(&b"qcow2"[..]),
                Some(&b"raw"[..]),
                Some(&b"12345678"[..]),
            ] {
                let b = Backing {
                    name: &name,
                    format,
                };
                let out = first_cluster(&hdr(12), Some(&b)).unwrap();
                assert_eq!(out.len(), 4096);
                let (p, e, n) = read_back(&out);
                assert_eq!(e.backing_format.as_deref(), format);
                assert_eq!(n.as_deref(), Some(&name[..]));
                assert_eq!(p.backing_file_size as usize, len);
                // no terminator byte after the name, and everything after is zero
                let end = usize::try_from(p.backing_file_offset).unwrap() + len;
                assert!(out[end..].iter().all(|&x| x == 0));
                // the name sits right after the extension area
                let fmt = format.map_or(0, |f| 8 + f.len().next_multiple_of(8));
                assert_eq!(
                    usize::try_from(p.backing_file_offset).unwrap(),
                    104 + fmt + 8
                );
            }
        }
    }

    #[test]
    fn extension_bytes_are_padded_and_terminated() {
        let b = Backing {
            name: b"x",
            format: Some(b"raw"),
        };
        let out = first_cluster(&hdr(9), Some(&b)).unwrap();
        assert_eq!(&out[104..108], &[0xe2, 0x79, 0x2a, 0xca]);
        assert_eq!(&out[108..112], &[0, 0, 0, 3]);
        assert_eq!(&out[112..120], b"raw\0\0\0\0\0");
        assert_eq!(&out[120..128], &[0u8; 8]);
        assert_eq!(out[128], b'x');
    }

    #[test]
    fn name_length_limits() {
        let h = hdr(12);
        let long = vec![b'a'; 1024];
        assert!(matches!(
            first_cluster(
                &h,
                Some(&Backing {
                    name: &long,
                    format: None
                })
            ),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            first_cluster(
                &h,
                Some(&Backing {
                    name: b"",
                    format: None
                })
            ),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn format_cap() {
        let h = hdr(12);
        let at_cap = vec![b'f'; 1023];
        let over = vec![b'f'; 1024];
        let out = first_cluster(
            &h,
            Some(&Backing {
                name: b"n",
                format: Some(&at_cap),
            }),
        )
        .unwrap();
        let (_, e, n) = read_back(&out);
        assert_eq!(e.backing_format.as_deref(), Some(&at_cap[..]));
        assert_eq!(n.as_deref(), Some(&b"n"[..]));
        assert_eq!(
            first_cluster(
                &h,
                Some(&Backing {
                    name: b"n",
                    format: Some(&over)
                })
            ),
            Err(Error::TooLarge("backing format name above 1023 bytes"))
        );
    }

    #[test]
    fn overflow_of_the_first_cluster_is_refused() {
        let h = hdr(9); // 512 bytes
        // 104 + 8 = 112; 400 name bytes fit exactly, 401 do not.
        let fit = vec![b'a'; 400];
        let over = vec![b'a'; 401];
        let out = first_cluster(
            &h,
            Some(&Backing {
                name: &fit,
                format: None,
            }),
        )
        .unwrap();
        assert_eq!(read_back(&out).2.as_deref(), Some(&fit[..]));
        assert!(matches!(
            first_cluster(
                &h,
                Some(&Backing {
                    name: &over,
                    format: None
                })
            ),
            Err(Error::Malformed(_))
        ));
        // a big format name pushes a small name out
        let f = vec![b'f'; 400];
        assert!(matches!(
            first_cluster(
                &h,
                Some(&Backing {
                    name: &[b'a'; 100],
                    format: Some(&f)
                })
            ),
            Err(Error::Malformed(_))
        ));
        // 1023 byte name and 1023 byte format do not fit 512 or 1024 byte clusters, but fit 4096
        let n = vec![b'a'; 1023];
        assert!(
            first_cluster(
                &hdr(10),
                Some(&Backing {
                    name: &n,
                    format: Some(&f)
                })
            )
            .is_err()
        );
        assert!(
            first_cluster(
                &hdr(12),
                Some(&Backing {
                    name: &n,
                    format: Some(&n)
                })
            )
            .is_ok()
        );
    }

    #[test]
    fn every_cluster_size_works() {
        for bits in 9..=21 {
            let b = Backing {
                name: b"base.qcow2",
                format: Some(b"qcow2"),
            };
            let out = first_cluster(&hdr(bits), Some(&b)).unwrap();
            assert_eq!(out.len(), 1 << bits);
            let (p, e, n) = read_back(&out);
            assert_eq!(p.cluster_bits, bits);
            assert_eq!(e.backing_format.as_deref(), Some(&b"qcow2"[..]));
            assert_eq!(n.as_deref(), Some(&b"base.qcow2"[..]));
        }
    }

    #[test]
    fn bad_cluster_bits_never_allocate_or_panic() {
        for bits in [0, 8, 22, 31, 32, 63, 64, 1000, u32::MAX] {
            assert!(matches!(
                first_cluster(&hdr(bits), None),
                Err(Error::Malformed(_))
            ));
        }
    }

    #[test]
    fn no_backing_writes_header_and_terminator() {
        let out = first_cluster(&hdr(12), None).unwrap();
        let (p, e, n) = read_back(&out);
        assert_eq!((p.backing_file_offset, p.backing_file_size), (0, 0));
        assert_eq!(e, Extensions::default());
        assert_eq!(n, None);
        assert_eq!(&out[104..112], &[0u8; 8]);
    }

    /// The recorded `overlay.qcow2` facts (`backing-filename`, `backing-filename-format`) are read from the fixture's
    /// JSON and fed through `first_cluster`; the same name and format must come back, in a 64 KiB first cluster.
    #[test]
    fn matches_the_recorded_overlay_facts() {
        let info = include_str!("../tests/oracle/recorded/overlay.info.json");
        let field = |key: &str| {
            let at = info.find(&alloc::format!("\"{key}\": \"")).unwrap();
            let rest = &info[at + key.len() + 5..];
            rest.as_bytes()[..rest.find('"').unwrap()].to_vec()
        };
        let (name, format) = (field("backing-filename"), field("backing-filename-format"));
        assert_eq!((&name[..], &format[..]), (&b"v3.qcow2"[..], &b"qcow2"[..]));
        let mut h = hdr(16);
        h.size = 262_144;
        let backing = Backing {
            name: &name,
            format: Some(&format),
        };
        let out = first_cluster(&h, Some(&backing)).unwrap();
        let (p, e, n) = read_back(&out);
        assert_eq!(n, Some(name));
        assert_eq!(e.backing_format, Some(format));
        assert_eq!(p.cluster_size(), 65536);
        assert_eq!(&out[..4], b"QFI\xfb");
    }
}

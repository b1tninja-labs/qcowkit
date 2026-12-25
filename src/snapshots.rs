//! The snapshot table (`qcow2.read`, listing only; `qemuspecs:qcow2@v11.1.4§13`): parse the snapshot entries the header
//! points at. An image with snapshots opens like any other: the header's L1 table is the live guest view and
//! these entries only name the other L1 tables (§13).
//!
//! Spec refs below name the section and, where it helps, the block (`¶n`, the 1-based block count of the section as
//! `qemuspecs_read` counts them). Section 13 holds, in order: the principle of operation, the directory paragraph
//! (¶4: "contiguous area ... `snapshots_offset` and `nb_snapshots` ... variable length, depending on the length of ID,
//! name and extra data"), and the entry layout (the literal block under "Snapshot table entry").

use crate::{ByteSource, Error, Header};
use alloc::vec;
use alloc::vec::Vec;

/// Bytes of the fixed part of an entry: bytes 0-39 of the entry layout (§13, entry layout).
const FIXED_LEN: u64 = 40;
/// [`FIXED_LEN`] as a buffer length.
const FIXED_BUF: usize = 40;
/// Entries are padded to the next multiple of 8 (§13, entry layout, "Padding to round up the snapshot table entry size
/// to the next multiple of 8").
const ENTRY_ALIGN: u64 = 8;
/// Extra data bytes 0-7, entry bytes 40-47: the 64-bit VM state size (§13, "Currently defined").
const EXTRA_VM_STATE: u32 = 8;
/// Extra data up to entry byte 55: adds the virtual disk size (§13); version 3 images must have at least this much.
const EXTRA_DISK_SIZE: u32 = 16;
/// Extra data up to entry byte 63: adds the icount (§13).
const EXTRA_ICOUNT: u32 = 24;

/// Crate cap on `nb_snapshots`. The specification gives no bound (§1 and §13 only say "number of snapshots"), so this
/// is a crate choice: far above any real image, small enough that the entry vector is bounded.
pub const MAX_SNAPSHOTS: u32 = 65_536;
/// Crate cap on the whole table, in bytes, padding included. The specification gives no bound; with 16-bit string
/// lengths an entry can reach 128 KiB plus its extra data, so this also bounds `extra_data_size`.
pub const MAX_TABLE_BYTES: u64 = 16 * 1024 * 1024;

/// One snapshot table entry; the fields are the spec's (§13, entry layout), in host byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// Entry bytes 0-7: offset of the snapshot's L1 table, a multiple of the cluster size.
    pub l1_table_offset: u64,
    /// Entry bytes 8-11: number of entries in that L1 table.
    pub l1_size: u32,
    /// The unique ID string (not null terminated, bytes as stored; may be empty).
    pub id: Vec<u8>,
    /// The snapshot name (not null terminated, bytes as stored; may be empty).
    pub name: Vec<u8>,
    /// Entry bytes 16-19: seconds since the Epoch at which the snapshot was taken.
    pub date_sec: u32,
    /// Entry bytes 20-23: the subsecond part, in nanoseconds.
    pub date_nsec: u32,
    /// Entry bytes 24-31: nanoseconds the guest had been running.
    pub vm_clock_nsec: u64,
    /// Entry bytes 32-35: the 32-bit VM state size, as stored (ignored when the 64-bit field is present).
    pub vm_state_size_32: u32,
    /// Entry bytes 36-39: the size of the extra data, as stored.
    pub extra_data_size: u32,
    /// The effective VM state size: extra bytes 40-47 when `extra_data_size >= 8`, else `vm_state_size_32` (§13: "If
    /// this field is present, the 32-bit value in bytes 32-35 is ignored").
    pub vm_state_size: u64,
    /// Entry bytes 48-55, the virtual disk size in bytes; `None` when the extra data ends before it.
    pub disk_size: Option<u64>,
    /// Entry bytes 56-63, the record/replay instruction count as stored (all ones is -1, "icount was disabled");
    /// `None` when the extra data ends before it.
    pub icount: Option<u64>,
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn be64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes([
        b[at],
        b[at + 1],
        b[at + 2],
        b[at + 3],
        b[at + 4],
        b[at + 5],
        b[at + 6],
        b[at + 7],
    ])
}

/// Read `len` bytes at `at` into a fresh vector. The caller has checked `at + len` against the source length and `len`
/// is at most 65535 (a 16-bit field), so the allocation is bounded.
fn read_string<S: ByteSource + ?Sized>(src: &S, at: u64, len: u16) -> Result<Vec<u8>, Error> {
    let mut v = vec![0u8; usize::from(len)];
    src.read_at(at, &mut v)?;
    Ok(v)
}

/// Read the snapshot table at `header.snapshots_offset`, `header.nb_snapshots` entries.
///
/// Reads only the table: nothing is allocated from a field before it is checked against [`MAX_SNAPSHOTS`],
/// [`MAX_TABLE_BYTES`] and the source length. The strings are kept as bytes. Extra data beyond byte 63 is ignored
/// (§13: "Unknown fields must be ignored"), as is its content; only its size is kept.
///
/// # Errors
/// [`Error::Malformed`] for a table that breaks the specification (a misaligned offset, a version 3 entry whose extra
/// data stops before byte 55, an entry that runs past the source), [`Error::TooLarge`] past the caps.
pub fn list<S: ByteSource + ?Sized>(src: &S, header: &Header) -> Result<Vec<Snapshot>, Error> {
    let count = header.nb_snapshots;
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_SNAPSHOTS {
        return Err(Error::TooLarge("nb_snapshots"));
    }
    // §1 (`snapshots_offset`): "Must be aligned to a cluster boundary". The shift is bounded first so a hand-built
    // header cannot overflow it (§1 `cluster_bits`: not less than 9).
    if !(9..=62).contains(&header.cluster_bits) {
        return Err(Error::Malformed("cluster_bits"));
    }
    let cluster = 1u64 << header.cluster_bits;
    let start = header.snapshots_offset;
    if start % cluster != 0 {
        return Err(Error::Malformed("snapshots_offset not cluster aligned"));
    }
    // Every entry is at least its 40 fixed bytes (a multiple of 8), so the table is at least this long; checking it
    // first rejects a huge `nb_snapshots` on a short source before anything is read.
    let min_len = u64::from(count) * FIXED_LEN;
    let src_len = src.len();
    if start.checked_add(min_len).is_none_or(|e| e > src_len) {
        return Err(Error::Malformed(
            "snapshot table past the end of the source",
        ));
    }

    let mut out = Vec::with_capacity(count as usize);
    // `pos` is the (8-aligned) start of the next entry.
    let mut pos = start;
    for _ in 0..count {
        let mut fixed = [0u8; FIXED_BUF];
        src.read_at(pos, &mut fixed)?;
        let l1_table_offset = be64(&fixed, 0);
        let l1_size = be32(&fixed, 8);
        let id_len = u16::from_be_bytes([fixed[12], fixed[13]]);
        let name_len = u16::from_be_bytes([fixed[14], fixed[15]]);
        let extra = be32(&fixed, 36);

        // §13 (entry bytes 0-7): "Must be aligned to a cluster boundary".
        if l1_table_offset % cluster != 0 {
            return Err(Error::Malformed(
                "snapshot l1_table_offset not cluster aligned",
            ));
        }
        // §13: "Version 3 images must include extra data at least up to byte 55".
        if header.version >= 3 && extra < EXTRA_DISK_SIZE {
            return Err(Error::Malformed(
                "snapshot extra data shorter than 16 bytes in a version 3 image",
            ));
        }
        // The entry is the fixed part, the extra data, the ID and the name (§13), all in u64 so nothing wraps. The
        // extra size is checked against the table cap before anything is sized from it.
        if u64::from(extra) > MAX_TABLE_BYTES {
            return Err(Error::TooLarge("snapshot extra_data_size"));
        }
        let body = FIXED_LEN + u64::from(extra) + u64::from(id_len) + u64::from(name_len);
        let padded = body.div_ceil(ENTRY_ALIGN) * ENTRY_ALIGN;
        let next = pos.checked_add(padded).ok_or(Error::Malformed(
            "snapshot entry past the end of the source",
        ))?;
        if next - start > MAX_TABLE_BYTES {
            return Err(Error::TooLarge("snapshot table"));
        }
        // The padding after the last entry may be missing from a truncated file; the entry itself may not.
        if pos + body > src_len {
            return Err(Error::Malformed(
                "snapshot entry past the end of the source",
            ));
        }

        // Extra data: only the defined fields are decoded, `min(extra, 24)` bytes are read (§13: "Unknown fields must
        // be ignored"). A field is present only when the extra data covers all of it.
        let mut known = [0u8; EXTRA_ICOUNT as usize];
        let known_len = extra.min(EXTRA_ICOUNT) as usize;
        src.read_at(pos + FIXED_LEN, &mut known[..known_len])?;
        let vm_state_size_32 = be32(&fixed, 32);
        let vm_state_size = if extra >= EXTRA_VM_STATE {
            be64(&known, 0)
        } else {
            u64::from(vm_state_size_32)
        };
        let disk_size = (extra >= EXTRA_DISK_SIZE).then(|| be64(&known, 8));
        let icount = (extra >= EXTRA_ICOUNT).then(|| be64(&known, 16));

        let id_at = pos + FIXED_LEN + u64::from(extra);
        let id = read_string(src, id_at, id_len)?;
        let name = read_string(src, id_at + u64::from(id_len), name_len)?;
        out.push(Snapshot {
            l1_table_offset,
            l1_size,
            id,
            name,
            date_sec: be32(&fixed, 16),
            date_nsec: be32(&fixed, 20),
            vm_clock_nsec: be64(&fixed, 24),
            vm_state_size_32,
            extra_data_size: extra,
            vm_state_size,
            disk_size,
            icount,
        });
        pos = next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(version: u32, count: u32, offset: u64) -> Header {
        Header {
            version,
            backing_file_offset: 0,
            backing_file_size: 0,
            cluster_bits: 9,
            size: 65536,
            crypt_method: 0,
            l1_size: 0,
            l1_table_offset: 512,
            refcount_table_offset: 1024,
            refcount_table_clusters: 1,
            nb_snapshots: count,
            snapshots_offset: offset,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: 4,
            header_length: if version == 3 { 104 } else { 72 },
            compression_type: 0,
        }
    }

    /// One entry with `extra` as its extra data (`extra.len()` is its size).
    fn entry(l1: u64, id: &[u8], name: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&l1.to_be_bytes());
        e.extend_from_slice(&7u32.to_be_bytes()); // l1_size
        e.extend_from_slice(&u16::try_from(id.len()).unwrap().to_be_bytes());
        e.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        e.extend_from_slice(&1000u32.to_be_bytes()); // date_sec
        e.extend_from_slice(&2000u32.to_be_bytes()); // date_nsec
        e.extend_from_slice(&3000u64.to_be_bytes()); // vm_clock_nsec
        e.extend_from_slice(&42u32.to_be_bytes()); // 32-bit vm state size
        e.extend_from_slice(&u32::try_from(extra.len()).unwrap().to_be_bytes());
        e.extend_from_slice(extra);
        e.extend_from_slice(id);
        e.extend_from_slice(name);
        while e.len() % 8 != 0 {
            e.push(0);
        }
        e
    }

    fn extra24(vm: u64, disk: u64, icount: u64) -> Vec<u8> {
        let mut x = Vec::new();
        x.extend_from_slice(&vm.to_be_bytes());
        x.extend_from_slice(&disk.to_be_bytes());
        x.extend_from_slice(&icount.to_be_bytes());
        x
    }

    /// A source of 512 zero bytes (the "header cluster") followed by `table`.
    fn image(table: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; 512];
        v.extend_from_slice(table);
        v
    }

    fn three() -> Vec<u8> {
        let mut t = entry(1024, b"1", b"one", &extra24(5, 65536, u64::MAX));
        t.extend(entry(1536, b"2", b"", &extra24(0, 65536, 0)));
        t.extend(entry(2048, b"", b"three", &extra24(0, 1, 2)));
        image(&t)
    }

    fn is_err_kind(r: &Result<Vec<Snapshot>, Error>) -> bool {
        matches!(r, Err(Error::Malformed(_) | Error::OutOfRange { .. }))
    }

    #[test]
    fn zero_snapshots_reads_nothing() {
        // The offset is garbage and the source empty: with nb_snapshots 0 nothing is looked at.
        let h = header(3, 0, 12345);
        assert_eq!(list(&[][..], &h), Ok(Vec::new()));
    }

    #[test]
    fn lists_entries_with_every_field() {
        let img = three();
        let got = list(&img[..], &header(3, 3, 512)).unwrap();
        assert_eq!(got.len(), 3);
        let a = &got[0];
        assert_eq!(a.l1_table_offset, 1024);
        assert_eq!(a.l1_size, 7);
        assert_eq!(a.id, b"1");
        assert_eq!(a.name, b"one");
        assert_eq!((a.date_sec, a.date_nsec), (1000, 2000));
        assert_eq!(a.vm_clock_nsec, 3000);
        assert_eq!(a.vm_state_size_32, 42);
        assert_eq!(a.extra_data_size, 24);
        // The 64-bit field wins over the 32-bit one.
        assert_eq!(a.vm_state_size, 5);
        assert_eq!(a.disk_size, Some(65536));
        assert_eq!(a.icount, Some(u64::MAX));
        // Zero-length strings are accepted and the next entry starts on the padded boundary.
        assert_eq!(got[1].name, b"");
        assert_eq!(got[2].id, b"");
        assert_eq!(got[2].name, b"three");
        assert_eq!(got[2].l1_table_offset, 2048);
    }

    #[test]
    fn extra_data_sizes_select_the_fields() {
        // Version 2 allows every size; each field needs the extra data to cover it whole.
        for (len, vm, disk, icount) in [
            (0usize, 42u64, None, None),
            (4, 42, None, None),
            (8, 9, None, None),
            (12, 9, None, None),
            (16, 9, Some(8), None),
            (23, 9, Some(8), None),
            (24, 9, Some(8), Some(7)),
        ] {
            let mut x = extra24(9, 8, 7);
            x.truncate(len);
            let img = image(&entry(1024, b"a", b"b", &x));
            let got = list(&img[..], &header(2, 1, 512)).unwrap();
            let s = &got[0];
            assert_eq!(
                (s.vm_state_size, s.disk_size, s.icount),
                (vm, disk, icount),
                "extra {len}"
            );
            assert_eq!(s.extra_data_size as usize, len);
        }
    }

    #[test]
    fn longer_extra_data_is_ignored() {
        let mut x = extra24(9, 8, 7);
        x.extend_from_slice(&[0xee; 40]);
        let img = image(&entry(1024, b"a", b"bc", &x));
        let got = list(&img[..], &header(3, 1, 512)).unwrap();
        assert_eq!(got[0].extra_data_size, 64);
        assert_eq!(got[0].icount, Some(7));
        assert_eq!(got[0].id, b"a");
        assert_eq!(got[0].name, b"bc");
    }

    #[test]
    fn version_3_needs_extra_data_to_byte_55() {
        let mut x = extra24(9, 8, 7);
        x.truncate(15);
        let img = image(&entry(1024, b"a", b"b", &x));
        assert!(matches!(
            list(&img[..], &header(3, 1, 512)),
            Err(Error::Malformed(_))
        ));
        let img = image(&entry(1024, b"a", b"b", &extra24(9, 8, 7)[..16]));
        assert!(list(&img[..], &header(3, 1, 512)).is_ok());
    }

    #[test]
    fn strings_keep_arbitrary_bytes() {
        let img = image(&entry(
            1024,
            &[0, 0xff, b'x'],
            &[0xc3, 0x28, 0],
            &extra24(0, 0, 0),
        ));
        let got = list(&img[..], &header(3, 1, 512)).unwrap();
        assert_eq!(got[0].id, [0, 0xff, b'x']);
        assert_eq!(got[0].name, [0xc3, 0x28, 0]);
    }

    #[test]
    fn nb_snapshots_over_the_cap_is_too_large() {
        let img = three();
        let h = header(3, MAX_SNAPSHOTS + 1, 512);
        assert_eq!(list(&img[..], &h), Err(Error::TooLarge("nb_snapshots")));
        // u32::MAX too, and no allocation sized from it.
        let h = header(3, u32::MAX, 512);
        assert_eq!(list(&img[..], &h), Err(Error::TooLarge("nb_snapshots")));
    }

    #[test]
    fn nb_snapshots_within_the_cap_but_past_the_source_is_malformed() {
        let img = three();
        let h = header(3, MAX_SNAPSHOTS, 512);
        assert!(matches!(list(&img[..], &h), Err(Error::Malformed(_))));
        // One more than the table holds.
        let h = header(3, 4, 512);
        assert!(is_err_kind(&list(&img[..], &h)));
    }

    #[test]
    fn misaligned_offsets_are_malformed() {
        let img = three();
        assert!(matches!(
            list(&img[..], &header(3, 3, 520)),
            Err(Error::Malformed(_))
        ));
        let img = image(&entry(1030, b"a", b"b", &extra24(0, 0, 0)));
        assert!(matches!(
            list(&img[..], &header(3, 1, 512)),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn a_well_formed_table_at_an_unaligned_offset_is_malformed() {
        // Nothing but `snapshots_offset` is wrong (§1: "Must be aligned to a cluster boundary").
        let mut img = vec![0u8; 520];
        img.extend(entry(1024, b"a", b"b", &extra24(0, 0, 0)));
        assert!(list(&img[..], &header(3, 1, 520)).is_err());
        assert!(
            list(&img[..], &header(3, 1, 520)).is_err_and(|e| matches!(e, Error::Malformed(_)))
        );
    }

    #[test]
    fn hostile_cluster_bits_do_not_panic() {
        let img = three();
        for bits in [0, 8, 63, 64, 200, u32::MAX] {
            let mut h = header(3, 3, 512);
            h.cluster_bits = bits;
            assert!(
                matches!(list(&img[..], &h), Err(Error::Malformed(_))),
                "{bits}"
            );
        }
    }

    #[test]
    fn truncated_table_is_an_error_at_every_length() {
        let img = three();
        let h = header(3, 3, 512);
        let full = img.len();
        // The last entry: 40 fixed + 24 extra + 5 name bytes, padded to 72. Its padding may be missing.
        let body_end = full - 3;
        for cut in 0..full {
            let r = list(&img[..cut], &h);
            if cut >= body_end {
                assert!(r.is_ok(), "cut {cut}");
            } else {
                assert!(is_err_kind(&r), "cut {cut}: {r:?}");
            }
        }
    }

    #[test]
    fn name_length_past_the_end_is_malformed() {
        let mut img = image(&entry(1024, b"a", b"bc", &extra24(0, 0, 0)));
        // Name length is entry bytes 14-15; claim 60000 bytes.
        img[512 + 14] = 0xea;
        img[512 + 15] = 0x60;
        assert!(matches!(
            list(&img[..], &header(3, 1, 512)),
            Err(Error::Malformed(_))
        ));
        // Same for the ID length (bytes 12-13).
        let mut img = image(&entry(1024, b"a", b"bc", &extra24(0, 0, 0)));
        img[512 + 12] = 0xff;
        img[512 + 13] = 0xff;
        assert!(matches!(
            list(&img[..], &header(3, 1, 512)),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn huge_extra_data_size_is_refused_before_any_read_of_it() {
        for huge in [u32::MAX, 0x8000_0000, 16 * 1024 * 1024 + 1] {
            let mut img = image(&entry(1024, b"a", b"bc", &extra24(0, 0, 0)));
            img[512 + 36..512 + 40].copy_from_slice(&huge.to_be_bytes());
            assert_eq!(
                list(&img[..], &header(3, 1, 512)),
                Err(Error::TooLarge("snapshot extra_data_size")),
                "{huge}"
            );
        }
        // Under the cap but past the source: Malformed, not a read.
        let mut img = image(&entry(1024, b"a", b"bc", &extra24(0, 0, 0)));
        img[512 + 36..512 + 40].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(matches!(
            list(&img[..], &header(3, 1, 512)),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn the_whole_table_is_capped() {
        // A sparse source whose every entry claims 1 MiB of extra data: the sum passes 16 MiB at the 16th entry, well
        // before the source ends and before 100 entries are read.
        struct Fab;
        impl ByteSource for Fab {
            fn len(&self) -> u64 {
                1 << 40
            }
            fn read_at(&self, _offset: u64, buf: &mut [u8]) -> Result<(), Error> {
                buf.fill(0);
                if buf.len() == 40 {
                    buf[36..40].copy_from_slice(&(1u32 << 20).to_be_bytes());
                }
                Ok(())
            }
        }
        let h = header(2, 100, 0);
        assert_eq!(list(&Fab, &h), Err(Error::TooLarge("snapshot table")));
    }

    #[test]
    fn offset_arithmetic_does_not_overflow() {
        let img = three();
        let h = header(3, 3, u64::MAX - 511);
        assert!(list(&img[..], &h).is_err());
        let h = header(3, 3, 1 << 62);
        assert!(list(&img[..], &h).is_err());
    }

    #[test]
    fn a_bit_flip_in_a_real_table_never_panics() {
        let img = three();
        let mut ok = 0;
        let mut err = 0;
        for byte in 512..img.len() {
            for bit in 0..8 {
                let mut m = img.clone();
                m[byte] ^= 1 << bit;
                for version in [2, 3] {
                    match list(&m[..], &header(version, 3, 512)) {
                        Ok(v) => {
                            assert_eq!(v.len(), 3);
                            ok += 1;
                        }
                        Err(_) => err += 1,
                    }
                }
            }
        }
        // Flips in strings and times are harmless; flips in lengths and alignments are caught.
        assert!(ok > 0 && err > 0, "ok {ok} err {err}");
    }
}

//! `qcow2.read` row, hostile input end to end: header, extensions and mapping together through the public API.
//! Nothing here sizes an allocation from a file value, so a hostile count is an error, never an abort.

use qcowkit::{ClusterKind, Error, Image, ext};

const V3_4K: &[u8] = include_bytes!("../oracle/recorded/v3-4k.qcow2");

type Patch = fn(&mut [u8; 512]);

fn put(h: &mut [u8; 512], at: usize, bytes: &[u8]) {
    h[at..at + bytes.len()].copy_from_slice(bytes);
}

/// A hand-built v3 header with 512-byte clusters; `patch` edits it before use.
fn header(patch: impl FnOnce(&mut [u8; 512])) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[0..4].copy_from_slice(b"QFI\xfb");
    h[4..8].copy_from_slice(&3u32.to_be_bytes());
    h[20..24].copy_from_slice(&9u32.to_be_bytes()); // cluster_bits
    h[24..32].copy_from_slice(&(1u64 << 30).to_be_bytes()); // size
    h[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size
    h[40..48].copy_from_slice(&512u64.to_be_bytes()); // l1_table_offset
    h[48..56].copy_from_slice(&1024u64.to_be_bytes()); // refcount_table_offset
    h[56..60].copy_from_slice(&1u32.to_be_bytes());
    h[96..100].copy_from_slice(&4u32.to_be_bytes()); // refcount_order
    h[100..104].copy_from_slice(&104u32.to_be_bytes()); // header_length
    patch(&mut h);
    h
}

#[test]
fn hostile_counts_error_without_allocating() {
    // Each patch is a field a file controls and a reader might size something from.
    let patches: [(&str, Patch); 8] = [
        ("l1_size", |h| put(h, 36, &u32::MAX.to_be_bytes())),
        ("refcount clusters", |h| put(h, 56, &u32::MAX.to_be_bytes())),
        ("cluster_bits huge", |h| put(h, 20, &u32::MAX.to_be_bytes())),
        ("cluster_bits 63", |h| put(h, 20, &63u32.to_be_bytes())),
        ("header_length", |h| put(h, 100, &u32::MAX.to_be_bytes())),
        ("backing size", |h| {
            put(h, 8, &200u64.to_be_bytes());
            put(h, 16, &u32::MAX.to_be_bytes());
        }),
        ("l1 offset", |h| put(h, 40, &u64::MAX.to_be_bytes())),
        ("snapshots", |h| put(h, 60, &u32::MAX.to_be_bytes())),
    ];
    for (name, patch) in patches {
        let bytes = header(patch);
        let opened = Image::open(&bytes[..]);
        match opened {
            Err(_) => {}
            Ok(img) => {
                // Accepted headers must still fail cleanly on every later step.
                let mut buf = [0u8; 16];
                let _ = img.map_cluster(0);
                let _ = img.read_at(0, &mut buf);
                let _ = ext::Extensions::parse(&bytes[..], img.header());
                let _ = ext::backing_file_name(&bytes[..], img.header());
                panic!("{name}: a hostile header was accepted");
            }
        }
    }
}

#[test]
fn the_integrated_reader_reads_the_real_fixture() {
    let img = Image::open(V3_4K).expect("a real qemu-img image opens");
    assert_eq!(img.header().cluster_size(), 4096);
    assert_eq!(ext::backing_file_name(V3_4K, img.header()), Ok(None));
    assert!(ext::Extensions::parse(V3_4K, img.header()).is_ok());
    assert!(matches!(
        img.map_cluster(0),
        Ok(ClusterKind::Standard { host_offset: 20480 })
    ));
    let mut buf = [0u8; 11];
    img.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"HELLO-QCOW2");
    let mut tail = [0u8; 4];
    img.read_at(200_000, &mut tail).unwrap();
    assert_eq!(&tail, b"TAIL");
    // A request past the virtual size is an error, not a short read.
    let mut past = [0u8; 8];
    let size = img.header().size;
    assert!(matches!(
        img.read_at(size - 4, &mut past),
        Err(Error::OutOfRange { .. })
    ));
}

#[test]
fn every_single_bit_flip_of_the_real_header_is_survivable() {
    for bit in 0..(112 * 8) {
        let mut bytes = V3_4K.to_vec();
        bytes[bit / 8] ^= 1 << (bit % 8);
        if let Ok(img) = Image::open(&bytes[..]) {
            let mut buf = [0u8; 64];
            let _ = img.read_at(0, &mut buf);
            let _ = ext::Extensions::parse(&bytes[..], img.header());
            let _ = ext::backing_file_name(&bytes[..], img.header());
        }
    }
}

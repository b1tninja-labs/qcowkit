//! `qcow2.write` row: raw to qcow2, read back through our own reader, refcounts checked independently.

use crate::util::{VecSink, bytes, refcount};
use qcowkit::{ClusterKind, Header, Image, convert};

/// A raw image of `len` bytes where cluster `i` is data if `pattern(i)`, else zeros.
fn raw_image(len: usize, cs: usize, pattern: impl Fn(usize) -> bool) -> Vec<u8> {
    let mut raw = bytes(7, len);
    for (i, chunk) in raw.chunks_mut(cs).enumerate() {
        if !pattern(i) {
            chunk.fill(0);
        }
    }
    raw
}

fn read_all(img: &Image<&[u8]>, size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    // Read in uneven pieces so reads cross cluster and table boundaries.
    let mut at = 0;
    let mut step = 1;
    while at < size {
        let n = step.min(size - at);
        img.read_at(at as u64, &mut out[at..at + n]).unwrap();
        at += n;
        step = step * 3 + 1;
    }
    out
}

#[test]
fn raw_to_qcow2_round_trips() {
    for cluster_bits in [9u32, 12, 16] {
        let cs = 1usize << cluster_bits;
        let sizes = [0, 1, cs - 1, cs, cs + 1, 3 * cs + 17, 70 * cs + 5];
        let patterns: [(&str, fn(usize) -> bool); 4] = [
            ("zeros", |_| false),
            ("all data", |_| true),
            ("sparse", |i| i % 5 == 2),
            ("tail only", |i| i >= 60),
        ];
        for size in sizes {
            for (name, pattern) in patterns {
                let raw = raw_image(size, cs, pattern);
                let mut sink = VecSink::default();
                convert(&raw[..], cluster_bits, &mut sink).unwrap();
                let out = sink.0;
                assert_eq!(
                    out.len() % cs,
                    0,
                    "{name} {size} {cluster_bits}: whole clusters"
                );
                let img = Image::open(&out[..]).unwrap_or_else(|e| panic!("{name} {size}: {e}"));
                // The stored size is rounded up to a whole 512-byte sector, as qemu keeps it.
                assert_eq!(img.header().size, size.next_multiple_of(512) as u64);
                assert_eq!(img.header().cluster_size(), cs as u64);
                assert_eq!(
                    read_all(&img, size),
                    raw,
                    "{name} {size} bits {cluster_bits}"
                );
            }
        }
    }
}

#[test]
fn refcounts_match_the_allocated_clusters() {
    for cluster_bits in [9u32, 12] {
        let cs = 1usize << cluster_bits;
        for size in [0, cs, 5 * cs + 3, 300 * cs] {
            for pattern in [|_| false, |_| true, |i: usize| i % 3 == 0] {
                let raw = raw_image(size, cs, pattern);
                let mut sink = VecSink::default();
                convert(&raw[..], cluster_bits, &mut sink).unwrap();
                let out = sink.0;
                let h = Header::parse(&out[..]).unwrap();
                let clusters = (out.len() / cs) as u64;
                // Every cluster of the file is used exactly once...
                for n in 0..clusters {
                    assert_eq!(refcount(&out, &h, n), 1, "cluster {n} of {clusters}");
                }
                // ...and nothing past the end is claimed, up to the end of the last refcount block.
                let per_block = (cs as u64) * 8 / 16;
                let covered = clusters.div_ceil(per_block) * per_block;
                for n in clusters..covered {
                    assert_eq!(refcount(&out, &h, n), 0, "cluster {n} past the end");
                }
                // The allocated data clusters are exactly the standard clusters the L2 tables name.
                let img = Image::open(&out[..]).unwrap();
                let mapped = (0..raw.len().div_ceil(cs))
                    .filter(|&i| {
                        matches!(
                            img.map_cluster((i * cs) as u64),
                            Ok(ClusterKind::Standard { .. })
                        )
                    })
                    .count();
                let nonzero = raw.chunks(cs).filter(|c| c.iter().any(|&b| b != 0)).count();
                assert_eq!(mapped, nonzero);
            }
        }
    }
}

#[test]
fn bad_cluster_bits_write_nothing() {
    for bad in [0u32, 8, 22, 63, u32::MAX] {
        let mut sink = VecSink::default();
        assert!(
            convert(&[1u8; 16][..], bad, &mut sink).is_err(),
            "bits {bad}"
        );
        assert!(sink.0.is_empty(), "nothing is written for bits {bad}");
    }
}

/// A source whose bytes differ between the two passes: the writer must notice, not write an inconsistent image.
struct Flaky {
    data: Vec<u8>,
    reads: std::cell::Cell<usize>,
    flip_after: usize,
}

impl qcowkit::ByteSource for Flaky {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), qcowkit::Error> {
        let n = self.reads.get();
        self.reads.set(n + 1);
        let start = offset as usize;
        buf.copy_from_slice(&self.data[start..start + buf.len()]);
        if n >= self.flip_after {
            buf.fill(0);
        }
        Ok(())
    }
}

#[test]
fn a_source_that_changes_between_passes_is_an_error() {
    let cs = 512;
    let data = bytes(3, 4 * cs);
    // Pass 1 reads 4 clusters; flipping afterwards makes pass 2 see zeros where pass 1 saw data.
    let src = Flaky {
        data,
        reads: std::cell::Cell::new(0),
        flip_after: 4,
    };
    let mut sink = VecSink::default();
    assert!(matches!(
        convert(&src, 9, &mut sink),
        Err(qcowkit::Error::Malformed(_))
    ));
}

//! `qcow2.write-compressed` row: raw to qcow2 with compressed clusters, read back through our own reader and judged by
//! our own checker (`qcowkit::check`, which counts the host clusters a span touches as the spec §10 and qemu do).

use crate::util::{VecSink, bytes};
use qcowkit::check::check;
use qcowkit::{Backing, ClusterKind, Error, Image, Options, ZeroClusters, convert_with};

fn write(raw: &[u8], opts: &Options<'_>) -> Vec<u8> {
    let mut sink = VecSink::default();
    convert_with(raw, opts, &mut sink).unwrap();
    sink.0
}

/// Text-like, runs, skewed bytes, a counter and noise, one kind per cluster, so spans of many sizes follow each other.
fn mixed(cs: usize, clusters: usize, tail: usize, seed: u64) -> Vec<u8> {
    let noise = bytes(seed, cs * clusters + tail);
    let text = b"the quick brown fox jumps over the lazy dog ";
    let mut v = Vec::new();
    for i in 0..clusters {
        let range = i * cs..(i + 1) * cs;
        match i % 7 {
            0 => v.extend(range.map(|k| text[k % text.len()])),
            1 => v.extend(range.map(|k| u8::try_from(k / 5 % 251).unwrap() | 1)),
            2 => v.extend(noise[range].iter().copied()),
            3 => v.extend(std::iter::repeat_n(0x41, cs)),
            4 => v.extend(std::iter::repeat_n(0, cs)),
            5 => v.extend(range.map(|k| b"aaaabbbccd"[(noise[k] % 10) as usize])),
            _ => v.extend(range.map(|k| if k % 97 == 0 { noise[k] | 1 } else { 0 })),
        }
    }
    v.extend((0..tail).map(|k| text[k % text.len()]).collect::<Vec<u8>>());
    v
}

fn read_all(img: &Image<&[u8]>, size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    let (mut at, mut step) = (0, 1);
    while at < size {
        let n = step.min(size - at);
        img.read_at(at as u64, &mut out[at..at + n]).unwrap();
        at += n;
        step = step * 3 + 1;
    }
    out
}

fn compressed_count(img: &Image<&[u8]>) -> u64 {
    let cs = img.header().cluster_size();
    (0..img.header().size.div_ceil(cs))
        .filter(|&i| matches!(img.map_cluster(i * cs), Ok(ClusterKind::Compressed { .. })))
        .count() as u64
}

fn opts(cluster_bits: u32, refcount_order: u32) -> Options<'static> {
    Options {
        refcount_order,
        compress: true,
        ..Options::new(cluster_bits)
    }
}

#[test]
fn compressed_images_read_back_and_check_clean_at_every_cluster_size_and_refcount_width() {
    for bits in 9u32..=16 {
        let cs = 1usize << bits;
        let clusters = if bits < 12 { 120 } else { 30 };
        for tail in [0, 1, cs / 3] {
            let raw = mixed(cs, clusters, tail, u64::from(bits));
            for order in 1..=6u32 {
                let out = write(&raw, &opts(bits, order));
                let what = format!("bits {bits} order {order} tail {tail}");
                let img = Image::open(&out[..]).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(read_all(&img, raw.len()), raw, "{what}");
                let report = check(&out[..]).unwrap();
                assert!(report.is_clean(), "{what}: {report:?}");
                assert_eq!(report.compressed_clusters, compressed_count(&img), "{what}");
                assert_eq!(report.host_clusters, (out.len() / cs) as u64, "{what}");
                if bits >= 12 {
                    assert!(compressed_count(&img) >= 10, "{what}");
                    let plain = write(&raw, &Options::new(bits));
                    assert!(out.len() < plain.len(), "{what}: not smaller");
                }
            }
        }
    }
}

#[test]
fn a_cluster_of_512_bytes_is_never_compressed() {
    // A compressed span is whole sectors and must be smaller than the cluster: with 512 byte clusters that cannot be.
    let raw = mixed(512, 40, 0, 3);
    let out = write(&raw, &opts(9, 4));
    assert_eq!(out, write(&raw, &Options::new(9)));
}

#[test]
fn incompressible_data_is_written_exactly_as_without_compression() {
    let raw = bytes(5, 40 << 12);
    assert_eq!(write(&raw, &opts(12, 4)), write(&raw, &Options::new(12)));
}

#[test]
fn the_output_is_deterministic() {
    let raw = mixed(4096, 50, 17, 2);
    assert_eq!(write(&raw, &opts(12, 4)), write(&raw, &opts(12, 4)));
}

#[test]
fn a_one_bit_refcount_refuses_compression_with_a_named_error() {
    let raw = mixed(4096, 8, 0, 1);
    let mut sink = VecSink::default();
    assert_eq!(
        convert_with(&raw[..], &opts(12, 0), &mut sink),
        Err(Error::Unsupported(
            "compressed clusters need a refcount_order of at least 1"
        ))
    );
    // without compression the same width is fine
    let plain = Options {
        compress: false,
        ..opts(12, 0)
    };
    convert_with(&raw[..], &plain, &mut sink).unwrap();
}

#[test]
fn spans_share_host_clusters_and_a_narrow_refcount_caps_the_sharing() {
    // 64 KiB clusters of a single repeated byte compress to a few dozen bytes, one sector each, so one host cluster
    // could hold 128 spans. With 2-bit refcounts (at most 3) a cluster holds the span that starts it plus two more.
    let cs = 1usize << 16;
    let raw: Vec<u8> = (0..400usize)
        .flat_map(|i| std::iter::repeat_n(u8::try_from(i % 250 + 1).unwrap(), cs))
        .collect();
    let wide = write(&raw, &opts(16, 4));
    let narrow = write(&raw, &opts(16, 1));
    for (out, what) in [(&wide, "16-bit"), (&narrow, "2-bit")] {
        let img = Image::open(&out[..]).unwrap();
        assert_eq!(compressed_count(&img), 400, "{what}");
        assert_eq!(read_all(&img, raw.len()), raw, "{what}");
        let report = check(&out[..]).unwrap();
        assert!(report.is_clean(), "{what}: {report:?}");
    }
    // 400 sectors of data: 4 host clusters hold them when sharing is unlimited, and the 2-bit file needs 400/3 of them.
    let data = |out: &Vec<u8>| out.len() / cs;
    let plain = write(&raw, &Options::new(16));
    assert!(
        data(&wide) + 395 <= data(&plain),
        "{} {}",
        data(&wide),
        data(&plain)
    );
    assert!(
        data(&narrow) > data(&wide) + 100,
        "{} {}",
        data(&narrow),
        data(&wide)
    );
    assert!(data(&narrow) < data(&plain) / 2);
}

#[test]
fn zero_clusters_and_a_backing_file_still_work_when_compressing() {
    let cs = 4096usize;
    let raw = mixed(cs, 40, 100, 6);
    for (zero_clusters, backing) in [
        (ZeroClusters::Omit, None),
        (ZeroClusters::Flag, None),
        (
            ZeroClusters::Omit,
            Some(Backing {
                name: b"base.img",
                format: Some(b"raw"),
            }),
        ),
    ] {
        let o = Options {
            zero_clusters,
            backing,
            ..opts(12, 4)
        };
        let out = write(&raw, &o);
        let img = Image::open(&out[..]).unwrap();
        assert_eq!(read_all(&img, raw.len()), raw);
        assert!(check(&out[..]).unwrap().is_clean());
        assert!(compressed_count(&img) > 5);
        // a compressed cluster sits at an offset that is a multiple of 512, never past the file
        for i in 0..40u64 {
            if let Ok(ClusterKind::Compressed { host_offset, .. }) = img.map_cluster(i * 4096) {
                assert_eq!(host_offset % 512, 0);
                assert!(host_offset < out.len() as u64);
            }
        }
    }
}

#[test]
fn a_source_with_only_compressible_clusters_ends_at_a_whole_cluster() {
    for n in 1..=9usize {
        let raw: Vec<u8> = (0..n << 12).map(|i| b"ab"[i / 4096 % 2]).collect();
        let out = write(&raw, &opts(12, 4));
        assert_eq!(out.len() % 4096, 0);
        let report = check(&out[..]).unwrap();
        assert!(report.is_clean(), "{n}: {report:?}");
        let img = Image::open(&out[..]).unwrap();
        assert_eq!(read_all(&img, raw.len()), raw);
    }
}

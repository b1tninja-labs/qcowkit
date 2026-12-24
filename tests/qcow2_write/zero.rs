//! `qcow2.write` row: zero clusters are not allocated.

use crate::util::{VecSink, bytes};
use qcowkit::{ClusterKind, Image, convert};

#[test]
fn zero_clusters_are_not_allocated() {
    let cs = 512usize;
    // Eight clusters: data, zero, zero, data, zero, zero, zero, data (the last one short).
    let mut raw = vec![0u8; 7 * cs + 100];
    for i in [0usize, 3, 7] {
        let end = ((i + 1) * cs).min(raw.len());
        raw[i * cs..end].copy_from_slice(&bytes(i as u64 + 1, end - i * cs));
    }
    let mut sink = VecSink::default();
    convert(&raw[..], 9, &mut sink).unwrap();
    let out = sink.0;
    let img = Image::open(&out[..]).unwrap();
    for i in 0..8u64 {
        let kind = img.map_cluster(i * cs as u64).unwrap();
        match i {
            0 | 3 | 7 => assert!(matches!(kind, ClusterKind::Standard { .. }), "cluster {i}"),
            _ => assert_eq!(kind, ClusterKind::Unallocated, "cluster {i}"),
        }
    }
    // The file holds exactly the metadata plus three data clusters: a fully zero image of the same size is smaller by that.
    let mut empty = VecSink::default();
    convert(&vec![0u8; raw.len()][..], 9, &mut empty).unwrap();
    assert_eq!(
        out.len() - empty.0.len(),
        3 * cs + cs,
        "three data clusters and one L2 table more than the empty image"
    );
    // A fully zero image has no L1 entry set: its single L1 cluster is all zeros.
    let h = img_header(&empty.0);
    let l1 = &empty.0[h.l1_table_offset as usize..][..8 * h.l1_size as usize];
    assert!(l1.iter().all(|&b| b == 0));
}

fn img_header(out: &[u8]) -> qcowkit::Header {
    qcowkit::Header::parse(out).unwrap()
}

#[test]
fn a_short_zero_tail_after_data_is_not_allocated_and_padding_is_zero() {
    let cs = 512usize;
    // A full data cluster, then a short all-zero tail: stale bytes of the full cluster must not leak into the tail.
    let mut raw = bytes(9, cs);
    raw.extend_from_slice(&[0u8; 100]);
    let mut sink = VecSink::default();
    convert(&raw[..], 9, &mut sink).unwrap();
    let img = Image::open(&sink.0[..]).unwrap();
    assert!(matches!(
        img.map_cluster(0),
        Ok(ClusterKind::Standard { .. })
    ));
    assert_eq!(img.map_cluster(cs as u64), Ok(ClusterKind::Unallocated));

    // A short data tail after a full data cluster: the bytes past the virtual size in its host cluster are zero.
    let mut raw = bytes(9, cs);
    raw.extend_from_slice(&bytes(5, 100));
    let mut sink = VecSink::default();
    convert(&raw[..], 9, &mut sink).unwrap();
    let img = Image::open(&sink.0[..]).unwrap();
    let Ok(ClusterKind::Standard { host_offset }) = img.map_cluster(cs as u64) else {
        panic!("the tail is data");
    };
    let host = host_offset as usize;
    assert!(sink.0[host + 100..host + cs].iter().all(|&b| b == 0));
}

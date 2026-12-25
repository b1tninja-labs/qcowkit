//! Our writer's output checks clean, in every refcount order, with and without zero clusters and a backing file.

use crate::util::{convert_image, raw};
use qcowkit::check::check;
use qcowkit::{Backing, Options, ZeroClusters};

#[test]
fn writer_output_checks_clean_in_every_configuration() {
    for bits in [9u32, 12] {
        let cs = 1usize << bits;
        let sources = [
            raw(cs, 0, &[]),
            raw(cs, 1, &[0]),
            raw(
                cs,
                3 * (cs / 8) + 5,
                &[0, 2, 70, cs / 8 + 1, 3 * (cs / 8) + 4],
            ),
            raw(cs, 40, &[]),
        ];
        for order in 0..=6u32 {
            for zero in [ZeroClusters::Omit, ZeroClusters::Flag] {
                for backing in [
                    None,
                    Some(Backing {
                        name: b"base.img",
                        format: None,
                    }),
                ] {
                    for (i, src) in sources.iter().enumerate() {
                        let mut o = Options::new(bits);
                        o.refcount_order = order;
                        o.zero_clusters = zero;
                        o.backing = backing;
                        let img = convert_image(src, &o);
                        let r = check(&img[..]).unwrap();
                        let what = format!(
                            "bits {bits} order {order} {zero:?} backing {} src {i}: {r:?}",
                            backing.is_some()
                        );
                        assert!(r.is_clean(), "{what}");
                        assert_eq!(r.host_clusters, img.len() as u64 / cs as u64, "{what}");
                        assert_eq!(r.referenced_clusters, r.host_clusters, "{what}");
                        assert_eq!(r.allocated_clusters, r.host_clusters, "{what}");
                        let data = src.chunks(cs).filter(|c| c.iter().any(|&b| b != 0)).count();
                        assert_eq!(r.data_clusters, data as u64, "{what}");
                        assert!(!r.dirty);
                    }
                }
            }
        }
    }
}

#[test]
fn a_cluster_size_of_two_mebibytes_checks_clean() {
    let cs = 1usize << 21;
    let img = convert_image(&raw(cs, 2, &[1]), &Options::new(21));
    let r = check(&img[..]).unwrap();
    assert!(r.is_clean(), "{r:?}");
    assert_eq!(r.data_clusters, 1);
}

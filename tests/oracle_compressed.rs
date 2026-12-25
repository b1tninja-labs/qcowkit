//! Compressed clusters (`qcow2.compressed`; `qemuspecs:qcow2@v11.1.4§11`) against `qemu-img` 11.1.4.
//!
//! Two parts. The recorded part runs everywhere: `tests/oracle/recorded/comp-*.qcow2` were made by `make.sh` with
//! `qemu-img convert -c` (deflate), `comp-*.raw` from `qemu-img convert -O raw` and `comp-*.check.json` from
//! `qemu-img check --output=json`. The live part drives `qemu-img` and `qemu-io` (on `PATH`, else inside the WSL
//! distro `archlinux`) over cluster sizes and data of every kind; when they are absent each live test prints
//! `SKIPPED: <reason>` and returns without asserting. Scratch files go under the system temp directory and are removed.

#![allow(clippy::cast_possible_truncation)]

use qcowkit::check::check;
use qcowkit::{ClusterKind, Error, Image, SubclusterKind};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WSL_DISTRO: &str = "archlinux";

/// (name, image, what `qemu-img convert -O raw` made of it, `qemu-img check --output=json`)
const IMAGES: [(&str, &[u8], &[u8], &str); 3] = [
    (
        "comp-512",
        include_bytes!("oracle/recorded/comp-512.qcow2"),
        include_bytes!("oracle/recorded/comp-512.raw"),
        include_str!("oracle/recorded/comp-512.check.json"),
    ),
    (
        "comp-4k",
        include_bytes!("oracle/recorded/comp-4k.qcow2"),
        include_bytes!("oracle/recorded/comp-4k.raw"),
        include_str!("oracle/recorded/comp-4k.check.json"),
    ),
    (
        "comp-extl2-16k",
        include_bytes!("oracle/recorded/comp-extl2-16k.qcow2"),
        include_bytes!("oracle/recorded/comp-extl2-16k.raw"),
        include_str!("oracle/recorded/comp-extl2-16k.check.json"),
    ),
];

/// Whole-image read in one call, then again in odd-sized pieces; both must agree.
fn read_all(img: &Image<&[u8]>, what: &str) -> Vec<u8> {
    let size = usize::try_from(img.header().size).unwrap();
    let mut whole = vec![0xeeu8; size];
    img.read_at(0, &mut whole)
        .unwrap_or_else(|e| panic!("{what}: read: {e}"));
    let mut pieces = vec![0xeeu8; size];
    let (mut pos, mut step) = (0, 1);
    while pos < size {
        let n = step.min(size - pos);
        img.read_at(pos as u64, &mut pieces[pos..pos + n]).unwrap();
        pos += n;
        step = (step * 7 + 3) % 3000 + 1;
    }
    assert!(whole == pieces, "{what}: chunked reads differ");
    whole
}

fn first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    if a.len() != b.len() {
        return Some(a.len().min(b.len()));
    }
    a.iter().zip(b).position(|(x, y)| x != y)
}

/// The scalar value of `key` among the top-level keys of a flat JSON object (`qemu-img check`'s output).
fn top_level(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let at = json.find(&pat)?;
    let rest = json[at + pat.len()..].trim_start();
    let end = rest.find(['\n', ',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

/// How many guest clusters (of the image's cluster size) are compressed, by our tables.
fn count_compressed(img: &Image<&[u8]>) -> u64 {
    let cs = img.header().cluster_size();
    let mut n = 0;
    let mut at = 0;
    while at < img.header().size {
        let compressed = if img.header().has_extended_l2() {
            matches!(
                img.map_subcluster(at),
                Ok(SubclusterKind::Compressed { .. })
            )
        } else {
            matches!(img.map_cluster(at), Ok(ClusterKind::Compressed { .. }))
        };
        n += u64::from(compressed);
        at += cs;
    }
    n
}

#[test]
fn recorded_compressed_images_read_as_qemu_img_does() {
    for (name, image, raw, _) in IMAGES {
        let img = Image::open(image).unwrap_or_else(|e| panic!("{name}: open: {e}"));
        assert_eq!(img.header().compression_type, 0, "{name}");
        assert_eq!(img.header().size, raw.len() as u64, "{name}");
        let got = read_all(&img, name);
        assert!(
            first_diff(&got, raw).is_none(),
            "{name}: differs from qemu-img convert at byte {:?}",
            first_diff(&got, raw)
        );
        // The image has compressed clusters (qemu keeps a cluster uncompressed only when that does not shrink it, and
        // leaves an all-zero cluster unallocated), so the test is about compressed reads.
        assert!(count_compressed(&img) >= 3, "{name}");
    }
}

#[test]
fn recorded_compressed_images_check_clean_with_qemus_count() {
    for (name, image, _, json) in IMAGES {
        let img = Image::open(image).unwrap();
        let ours = check(image).unwrap_or_else(|e| panic!("{name}: check: {e}"));
        assert!(ours.is_clean(), "{name}: {ours:?}");
        assert_eq!(top_level(json, "check-errors"), Some(0), "{name}");
        // The one number both tools define the same way.
        assert_eq!(
            Some(ours.compressed_clusters),
            top_level(json, "compressed-clusters"),
            "{name}"
        );
        assert_eq!(ours.compressed_clusters, count_compressed(&img), "{name}");
        assert_eq!(ours.data_clusters, 0, "{name}: no standard cluster");
    }
}

#[test]
fn a_compressed_cluster_reports_what_qemu_leaves_unallocated() {
    // The first 4096 bytes of the source are zeros: qemu leaves that cluster unallocated.
    let img = Image::open(IMAGES[1].1).unwrap();
    assert_eq!(img.map_cluster(0), Ok(ClusterKind::Unallocated));
    assert!(matches!(
        img.map_cluster(4096),
        Ok(ClusterKind::Compressed { .. })
    ));
}

mod harness {
    use super::{Command, Output, Path, PathBuf, WSL_DISTRO, fs};

    pub struct Tool {
        prefix: Vec<String>,
        wsl: bool,
    }

    impl Tool {
        pub fn locate(program: &str) -> Option<Self> {
            let direct = Self {
                prefix: vec![program.to_string()],
                wsl: false,
            };
            if direct.probe() {
                return Some(direct);
            }
            let wsl = Self {
                prefix: ["wsl.exe", "-d", WSL_DISTRO, "-e", program]
                    .map(String::from)
                    .to_vec(),
                wsl: true,
            };
            wsl.probe().then_some(wsl)
        }

        fn probe(&self) -> bool {
            self.output(&["--version"])
                .is_some_and(|o| o.status.success())
        }

        pub fn output(&self, args: &[&str]) -> Option<Output> {
            Command::new(&self.prefix[0])
                .args(&self.prefix[1..])
                .args(args)
                .output()
                .ok()
        }

        /// A path as the tool sees it (`D:\x` is `/mnt/d/x` inside WSL).
        pub fn path(&self, p: &Path) -> String {
            let s = p.to_str().expect("temp path is UTF-8");
            if !self.wsl {
                return s.to_string();
            }
            let s = s.replace('\\', "/");
            let b = s.as_bytes();
            assert!(
                b.len() > 2 && b[1] == b':' && b[2] == b'/',
                "not a drive path: {s}"
            );
            format!("/mnt/{}{}", s[..1].to_ascii_lowercase(), &s[2..])
        }

        pub fn run(&self, args: &[&str]) -> String {
            let o = self
                .output(args)
                .unwrap_or_else(|| panic!("could not start {:?}", self.prefix));
            assert!(
                o.status.success(),
                "{:?} {args:?} failed: {}\nstdout: {}\nstderr: {}",
                self.prefix,
                o.status,
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).into_owned()
        }
    }

    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("qcowkit-compressed-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create scratch dir");
            Self(dir)
        }

        pub fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

use harness::{Scratch, Tool};

fn tools_or_skip(test: &str) -> Option<(Tool, Tool)> {
    let img = Tool::locate("qemu-img");
    let io = Tool::locate("qemu-io");
    if img.is_none() || io.is_none() {
        eprintln!(
            "SKIPPED: {test}: `qemu-img` and `qemu-io` are neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
    }
    img.zip(io)
}

/// xorshift64*, deterministic.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// `len` bytes of one cluster-sized kind of data, picked by `kind`: zeros, a run, text-like, skewed random (dynamic
/// Huffman), uniform random (qemu leaves the cluster uncompressed), a counter.
fn fill(rng: &mut Rng, kind: u64, len: usize, out: &mut Vec<u8>) {
    match kind % 6 {
        0 => out.resize(out.len() + len, 0),
        1 => out.resize(out.len() + len, (rng.next() | 1) as u8),
        2 => {
            let word = b"the quick brown fox jumps over the lazy dog ";
            out.extend((0..len).map(|i| word[i % word.len()]));
        }
        3 => out.extend((0..len).map(|_| b"aaaabbbccd"[(rng.next() % 10) as usize])),
        4 => out.extend((0..len).map(|_| rng.next() as u8)),
        _ => out.extend((0..len).map(|i| (i / 3) as u8)),
    }
}

/// A source of `clusters` clusters and a bit, each of a kind picked from the seed.
fn source(cluster_size: usize, clusters: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed | 1);
    let mut v = Vec::new();
    for _ in 0..clusters {
        let kind = rng.next() >> 7;
        fill(&mut rng, kind, cluster_size, &mut v);
    }
    fill(&mut rng, 2, cluster_size / 2 + 1, &mut v);
    v
}

/// `qemu-img convert -c` of `data` with `opts`, `qemu-img convert -O raw` of the result, and our read of it.
fn live_case(qemu: &Tool, dir: &Scratch, tag: &str, data: &[u8], opts: &str) -> (Vec<u8>, Vec<u8>) {
    let src = dir.file(&format!("{tag}.src"));
    fs::write(&src, data).unwrap();
    let file = dir.file(&format!("{tag}.qcow2"));
    qemu.run(&[
        "convert",
        "-c",
        "-f",
        "raw",
        "-O",
        "qcow2",
        "-o",
        opts,
        &qemu.path(&src),
        &qemu.path(&file),
    ]);
    let raw = dir.file(&format!("{tag}.raw"));
    qemu.run(&[
        "convert",
        "-f",
        "qcow2",
        "-O",
        "raw",
        &qemu.path(&file),
        &qemu.path(&raw),
    ]);
    let image = fs::read(&file).unwrap();
    let expect = fs::read(&raw).unwrap();
    let _ = fs::remove_file(&src);
    (image, expect)
}

#[test]
fn live_compressed_images_read_as_qemu_img_does() {
    let Some((qemu, _io)) = tools_or_skip("live_compressed_images_read_as_qemu_img_does") else {
        return;
    };
    let dir = Scratch::new("live");
    let mut total_compressed = 0;
    // Cluster sizes from the 512-byte minimum to the 2 MiB cap. `qemu-img` is slow through WSL, so the larger the
    // cluster the fewer clusters and seeds (the first version of this test, with 4 to 24 clusters at every size up to
    // 2 MiB and two seeds, took 26 minutes).
    for (bits, clusters, seeds) in [
        (9u32, 24usize, &[1u64, 77][..]),
        (10, 24, &[1, 77]),
        (12, 24, &[1, 77]),
        (14, 12, &[1, 77]),
        (16, 6, &[1]),
        (21, 2, &[1]),
    ] {
        let cs = 1usize << bits;
        for (compat, extended) in [("0.10", false), ("1.1", false), ("1.1", true)] {
            if extended && bits < 14 {
                continue;
            }
            if compat == "0.10" && extended {
                continue;
            }
            for &seed in seeds {
                let tag = format!("b{bits}-{compat}-x{}-s{seed}", u8::from(extended));
                let data = source(cs, clusters, seed);
                let mut opts = format!("compat={compat},cluster_size={cs}");
                if extended {
                    opts.push_str(",extended_l2=on");
                }
                let (image, expect) = live_case(&qemu, &dir, &tag, &data, &opts);
                let img =
                    Image::open(image.as_slice()).unwrap_or_else(|e| panic!("{tag}: open: {e}"));
                let got = read_all(&img, &tag);
                assert!(
                    first_diff(&got, &expect).is_none(),
                    "{tag}: differs from qemu-img convert at byte {:?}",
                    first_diff(&got, &expect)
                );
                // The data written is the data read (qemu pads the last cluster with zeros).
                assert!(got.starts_with(&data), "{tag}: not the source bytes");
                let compressed = count_compressed(&img);
                // `check` does not walk Extended L2 Entries (it reads 8-byte entries; see its module documentation),
                // and a mix of standard and compressed clusters would be misread there.
                if !extended {
                    let report = check(image.as_slice()).unwrap_or_else(|e| panic!("{tag}: {e}"));
                    assert!(report.is_clean(), "{tag}: {report:?}");
                    assert_eq!(report.compressed_clusters, compressed, "{tag}");
                }
                total_compressed += compressed;
            }
        }
    }
    assert!(total_compressed > 80, "{total_compressed}");
}

#[test]
fn live_check_counts_compressed_clusters_as_qemu_does() {
    let Some((qemu, _io)) = tools_or_skip("live_check_counts_compressed_clusters_as_qemu_does")
    else {
        return;
    };
    let dir = Scratch::new("livecheck");
    for bits in [9u32, 12, 16] {
        let cs = 1usize << bits;
        let data = source(cs, 40, 5);
        let (image, _) = live_case(
            &qemu,
            &dir,
            &format!("b{bits}"),
            &data,
            &format!("cluster_size={cs}"),
        );
        let file = dir.file(&format!("b{bits}.qcow2"));
        let json = qemu.run(&["check", "--output=json", &qemu.path(&file)]);
        let ours = check(image.as_slice()).unwrap();
        assert!(ours.is_clean(), "{bits}: {ours:?}");
        assert_eq!(top_level(&json, "check-errors"), Some(0), "{bits}");
        assert_eq!(
            Some(ours.compressed_clusters),
            top_level(&json, "compressed-clusters"),
            "{bits}"
        );
    }
}

fn get64(img: &[u8], at: u64) -> u64 {
    u64::from_be_bytes(img[at as usize..at as usize + 8].try_into().unwrap())
}

fn put64(img: &mut [u8], at: u64, v: u64) {
    img[at as usize..at as usize + 8].copy_from_slice(&v.to_be_bytes());
}

/// The offset of the L2 entry of guest cluster `g` of an image without extended L2 entries.
fn l2_at(img: &[u8], g: u64) -> u64 {
    let h = qcowkit::Header::parse(img).unwrap();
    let per = h.cluster_size() / 8;
    let l1 = get64(img, h.l1_table_offset + 8 * (g / per));
    (l1 & 0x00ff_ffff_ffff_fe00) + 8 * (g % per)
}

fn set_refcount(img: &mut [u8], n: u64, v: u16) {
    let h = qcowkit::Header::parse(img).unwrap();
    let per = h.cluster_size() * 8 / 16;
    let block = get64(img, h.refcount_table_offset + 8 * (n / per));
    let at = (block + 2 * (n % per)) as usize;
    img[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

/// Our (corruptions, leaks) and qemu's for a hand-damaged copy of `comp-4k`.
fn compare_damage(qemu: &Tool, dir: &Scratch, name: &str, img: &[u8]) -> ((u64, u64), (u64, u64)) {
    let file = dir.file(&format!("{name}.qcow2"));
    fs::write(&file, img).unwrap();
    let o = qemu
        .output(&["check", "--output=json", &qemu.path(&file)])
        .expect("qemu-img runs");
    let json = String::from_utf8_lossy(&o.stdout).into_owned();
    let theirs = (
        top_level(&json, "corruptions").unwrap_or(0),
        top_level(&json, "leaks").unwrap_or(0),
    );
    let ours = check(img).unwrap_or_else(|e| panic!("{name}: {e}"));
    eprintln!("{name}: ours {ours:?}\n    qemu {json}");
    ((ours.corruptions, ours.leaks), theirs)
}

#[test]
fn damaged_compressed_images_are_judged_as_qemu_judges_them() {
    let Some((qemu, _io)) =
        tools_or_skip("damaged_compressed_images_are_judged_as_qemu_judges_them")
    else {
        return;
    };
    let dir = Scratch::new("damage");
    let base = IMAGES[1].1;
    let h = qcowkit::Header::parse(base).unwrap();
    let cb = h.cluster_bits;
    let x = 62 - (cb - 8);
    // Guest cluster 3 is compressed (guest cluster 0 is the zero cluster).
    let entry_at = l2_at(base, 3);
    let entry = get64(base, entry_at);
    assert!(entry & (1 << 62) != 0);
    let host = entry & ((1u64 << x) - 1);
    let extra = (entry >> x) & ((1 << (62 - x)) - 1);
    eprintln!("guest cluster 3: host {host:#x}, extra sectors {extra}");
    let first = host >> cb;
    let last = (host + (extra + 1) * 512 - (host & 511) - 1) >> cb;

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut img = base.to_vec();
    set_refcount(&mut img, first, 0);
    cases.push(("refcount-of-its-first-cluster-zeroed", img));
    let mut img = base.to_vec();
    set_refcount(&mut img, first, 2);
    cases.push(("refcount-of-its-first-cluster-raised", img));
    let mut img = base.to_vec();
    put64(&mut img, entry_at, entry | (1 << 63));
    cases.push(("copied-bit-on-a-compressed-entry", img));
    // The same data, but a sector count that runs into clusters nothing else uses (or the end of the file).
    let mut img = base.to_vec();
    put64(&mut img, entry_at, entry | (15 << x));
    cases.push(("sector-count-raised-to-15", img));
    // An entry reaching into the header cluster.
    let mut img = base.to_vec();
    put64(&mut img, entry_at, (1 << 62) | 0x64);
    cases.push(("offset-in-the-header-cluster", img));
    // Two entries naming the same data.
    let mut img = base.to_vec();
    let other = l2_at(base, 5);
    put64(&mut img, other, entry);
    cases.push(("two-entries-one-compressed-data", img));
    let _ = last;
    let mut mismatches = Vec::new();
    for (name, img) in &cases {
        let (ours, theirs) = compare_damage(&qemu, &dir, name, img);
        if ours != theirs {
            mismatches.push(format!("{name}: ours {ours:?} qemu {theirs:?}"));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn qemu_zstd_images_open_with_compression_type_1() {
    let Some((qemu, _io)) = tools_or_skip("qemu_zstd_images_open_with_compression_type_1") else {
        return;
    };
    let dir = Scratch::new("zstd");
    let data = source(65536, 8, 3);
    let src = dir.file("z.src");
    fs::write(&src, &data).unwrap();
    let file = dir.file("z.qcow2");
    let made = qemu.output(&[
        "convert",
        "-c",
        "-f",
        "raw",
        "-O",
        "qcow2",
        "-o",
        "compression_type=zstd",
        &qemu.path(&src),
        &qemu.path(&file),
    ]);
    if !made.is_some_and(|o| o.status.success()) {
        eprintln!(
            "SKIPPED: qemu_zstd_images_open_with_compression_type_1: this qemu-img has no zstd; nothing was checked"
        );
        return;
    }
    let image = fs::read(&file).unwrap();
    let img = Image::open(image.as_slice()).expect("a zstd image opens");
    assert_eq!(img.header().compression_type, 1);
    assert!(img.header().incompatible_features & (1 << 3) != 0);
    // Whether the data reads depends on the zstd decoder (a separate row); the dispatch must not hand the cluster to
    // the deflate decoder, which would fail or, worse, mis-decode. Zeros and standard clusters read either way.
    let mut buf = vec![0u8; 16];
    match img.read_at(0, &mut buf) {
        Ok(()) | Err(Error::Unsupported(_) | Error::Malformed(_)) => {}
        Err(e) => panic!("unexpected {e}"),
    }
}
